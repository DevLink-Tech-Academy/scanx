import type { Finding, TraceStep } from "@scanx-sec/core";
import type { LanguageId } from "@scanx-sec/parser";
import type { Rule, PatternClause, ContextOperators } from "./schema.js";
import type { RuleEngine } from "./runner.js";
import type { CompiledPattern } from "./pattern.js";
import { rootComparedChildren } from "./matcher.js";
import { effectiveTaint, constraintsForSanitizers } from "./loader.js";
import {
  bindingLeafNames, buildNodeIndex, lowerBoundPos, selectPath, subtreeRange, traceStep, walk,
  type NodeIndex, type TsNode,
} from "./ast.js";
import { metavarName, ELLIPSIS } from "./pattern.js";
import { getLanguageSupport } from "./languages/index.js";
import type { CallSpec, LanguageSupport } from "./languages/types.js";
import { clauseMatches, constraintsHold, hasContextOps, type ClausePair } from "./filters.js";
import {
  calleeNameIn, fileCallInfo, nonValueChild, nonValueFacts, parentPositions,
  type CallCond, type CallSite, type CallSummaryOptions, type FileCallInfo, type GuardKind,
} from "./callsum.js";

/** Re-exported (not redeclared) so taint consumers get the clause shape from
 * the module that owns it. */
export type { ClausePair } from "./filters.js";

/**
 * The metavariable a sink clause uses to name the expression whose taint it
 * reports (spec §6.2). Absent from a clause, the whole match is the data.
 * Exported so the interprocedural pass can tell WHICH argument of a call a
 * sink report already covers.
 */
export const DATA_METAVAR = "DATA";

/** Trace hops are built by ast.ts so every producer truncates identically. */
const step = (file: string, n: TsNode, note: string): TraceStep => traceStep(file, n, note);

/**
 * An incoming taint trace, plus the index of the function parameter it is
 * rooted at (`null` when the taint originates from a source pattern rather
 * than from a pre-seeded root). The index rides along every derived trace so
 * an interprocedural driver (Plan 3 Task 6) can map a callee parameter back to
 * the argument position at the call site.
 */
export interface Rooted {
  steps: TraceStep[];
  paramIndex: number | null;
  /**
   * taint.field-reads-clean only: the name holds the secret VALUE itself (its
   * assignment was the source, or a method call on it), not an object that
   * contains it — so a member read on it (`pw.Length`) is still tainted.
   */
  holdsValue?: boolean;
  /**
   * FP tuning R4a / R5: the taint holds only if, for at least one alternative, NONE
   * of its conditions is cut across files — a call of another file that drops this
   * argument from its result, or a guard of another file that vets the name. Absent:
   * unconditional. See callcond.ts.
   */
  alts?: CallCond[][];
}

/** Bounds of a conditional taint: more alternatives make it unconditional, more conditions are dropped. */
const MAX_ALTS = 4;
const MAX_CONDS = 6;

/** The call-summary options of the engine for `lang` (config-driven). */
export function summaryOptions(engine: RuleEngine, lang: LanguageId): CallSummaryOptions {
  const v = engine.options.lookupCalls;
  const lookup = v === undefined ? undefined : v instanceof RegExp ? v : v[lang];
  return {
    ...(lookup ? { lookupCalls: lookup } : {}),
    ...(engine.options.summaryRounds !== undefined ? { rounds: engine.options.summaryRounds } : {}),
  };
}

/** `r` without conditions (unconditional). */
function withoutAlts(r: Rooted): Rooted {
  const out: Rooted = { steps: r.steps, paramIndex: r.paramIndex };
  if (r.holdsValue) out.holdsValue = true;
  return out;
}

/**
 * G7: the PARAMETER roots reaching an expression besides `primary`, one per
 * distinct `paramIndex`, ascending. `search(skip)` re-runs the expression's
 * taint search admitting only parameter roots outside `skip`; each round adds
 * the root it finds, so the loop ends after at most one round per parameter.
 */
function moreParamRoots(primary: Rooted, search: (skip: ReadonlySet<number>) => Rooted | null): Rooted[] {
  const skip = new Set<number>();
  if (primary.paramIndex !== null) skip.add(primary.paramIndex);
  const out: Rooted[] = [];
  for (let r = search(skip); r && r.paramIndex !== null && !skip.has(r.paramIndex); r = search(skip)) {
    out.push(r);
    skip.add(r.paramIndex);
  }
  return out.sort((a, b) => a.paramIndex! - b.paramIndex!);
}

/** The cross-file handle of argument `index` of `site`. */
function callRef(calls: FileCallInfo, site: CallSite, index: number, lookupCall = false): CallCond["ref"] {
  const recvType = calls.recvType(site);
  return {
    name: site.name, argIndex: index,
    ...(site.argCount !== undefined ? { argCount: site.argCount } : {}),
    ...(recvType !== undefined ? { recvType } : {}),
    ...(lookupCall ? { lookupCall: true as const } : {}),
  };
}

/** `r` with condition `c` added to every alternative (its own taint, gated by a guard of another file). */
function withCond(r: Rooted, c: CallCond): Rooted {
  return { ...r, alts: (r.alts ?? [[]]).map((a) => [...a, c].slice(0, MAX_CONDS)) };
}

/** A rule's taint clauses, compiled once per (rule, language). */
export interface CompiledTaint {
  sources: ClausePair[];
  /**
   * Fix round 1 (Task 10 Ruling A): the OBJECT-PREFIX of every source clause
   * whose pattern text is member-shaped with a trailing metavariable property
   * (`req.query.$X` -> `req.query`), compiled the same way as `sources`. Lets
   * a destructuring LHS whose RHS is the bare source object itself become a
   * source root — see {@link propagateUnit}'s `objectSourceOf`. Detected on
   * PATTERN TEXT (rule data), so no language/grammar knowledge leaks into
   * this module: a clause with no such suffix contributes nothing here.
   */
  sourceObjects: ClausePair[];
  /**
   * W3a: the bare annotation names of the rule's `{ param-annotation: N }`
   * source clauses (schema.ts). NOT a compiled pattern — there is nothing to
   * parse — and deliberately not consumed inside {@link propagateUnit}, which
   * stays roots-driven and grammar-free: the driver (summary.ts) turns each
   * matching parameter into a SOURCE-rooted entry of the walk's `roots` map.
   * Empty for every rule without such a clause.
   */
  paramAnnotations: ReadonlySet<string>;
  /** Plan 12: seed the request-bound parameters of route handlers (summary.ts). */
  routeParams: boolean;
  /** Plan 12: out-argument sources (`taints: "address-args"`), matched against calls in {@link propagateUnit}. */
  outArgSources: ClausePair[];
  /** Plan 13: see TaintClause.fieldReadsClean. */
  fieldReadsClean: boolean;
  /** FP tuning R1: see TaintClause.scalarTaint. */
  scalarTaint: boolean;
  /** FP tuning R4: see TaintClause.lookups. */
  lookups?: "clean" | "source";
  /** FP tuning R5 / G1: the summarized guard kinds that clear this rule's taint (TaintClause.guards). */
  guardKinds: ReadonlySet<GuardKind>;
  /** FP tuning R5 / G1: guard METHOD names from `sast.taintGuards.<category>`. */
  guardNames: ReadonlySet<string>;
  /** The language compiled for (call summaries are per language). */
  lang: LanguageId;
  /** Call-summary options from the engine (config). */
  summaryOpts: CallSummaryOptions;
  sinks: ClausePair[];
  sanitizers: ClausePair[];
  /** The rule's constraints over a sanitizer match's captures (a name-shaped escaper, `$ESC($X)`); absent when the rule has none. */
  sanitizerAccept?: (captures: Map<string, TsNode>) => boolean;
}

/** Matches a source pattern's trailing `.$NAME` (uppercase metavariable
 * property, spec §6.1 syntax) so its OBJECT PREFIX can be derived and
 * compiled as a standalone pattern — e.g. `req.query.$X` -> `req.query`. */
const OBJECT_SOURCE_SUFFIX = /\.\$[A-Z][A-Z0-9_]*$/;

/**
 * For every source clause whose pattern ends in `.$NAME`, compiles the
 * object-prefix pattern. The same clause's `pattern-not`, if any, carries
 * over VERBATIM — the identical compiled pattern, now matched against the
 * bare-object node instead of the property-access node. It does NOT follow
 * that a property-specific `pattern-not` suppresses the bare-object form:
 * `pattern-not: req.query.safe` matches a `req.query.safe` node, never a
 * bare `req.query` node, so `const { safe } = req.query` still fires even
 * though `req.query.safe` directly would not. Field-insensitive, the same
 * boundary destructuring already accepts elsewhere in this file. A clause
 * without the `.$NAME` suffix, or whose derived pattern does not parse,
 * contributes nothing: this is a best-effort ADDITION on top of `sources`,
 * never a requirement for the rule to function.
 */
async function compileSourceObjects(
  engine: RuleEngine,
  clauses: PatternClause[],
  lang: LanguageId,
): Promise<ClausePair[]> {
  const out: ClausePair[] = [];
  for (const c of clauses) {
    const m = OBJECT_SOURCE_SUFFIX.exec(c.pattern);
    if (!m) continue;
    const objPattern = c.pattern.slice(0, -m[0].length);
    if (!objPattern) continue;
    const cp = await engine.compiled(lang, objPattern);
    if (!cp) continue; // does not parse standalone: no object-source support for this clause
    let not: CompiledPattern | null = null;
    const notSrc = c["pattern-not"];
    if (notSrc) not = await engine.compiled(lang, notSrc); // failure already warned by compileAll
    out.push({ cp, not });
  }
  return out;
}

/**
 * The node TYPE a clause's pattern can match at its root, or null when the
 * pattern root is a metavariable (which matches any node). Used only as a
 * PREFILTER: `matchNode` already rejects a type mismatch on its first
 * comparison for a non-metavariable root, so skipping those candidates by type
 * is exactly equivalent to calling the matcher and getting null — it just does
 * not pay for the call. Null anywhere in the set makes the whole prefilter
 * null, i.e. "cannot prefilter, try every clause".
 */
function clauseRootTypes(pairs: ClausePair[]): Set<string> | null {
  const out = new Set<string>();
  for (const p of pairs) {
    const root = p.cp.root;
    if (root.namedChildCount === 0 && metavarName(root.text) !== null) return null;
    out.add(root.type);
  }
  return out;
}

/**
 * Everything about one (rule, file) pair that does not change between unit
 * walks, computed once: the flattened {@link NodeIndex} and, over it, the
 * positions a SOURCE clause root-matches, the ids a SANITIZER clause
 * root-matches, and the sink prefilter.
 *
 * This is a pure memo of results {@link propagateUnit} would otherwise
 * recompute per unit and per expression — the source search alone used to
 * re-run every source clause against every node of every expression it
 * inspected. Building it is one linear pass; it answers "is this node a source
 * match?" and "which source match comes first under this expression?" without
 * touching the CST again.
 */
export interface TaintScan {
  index: NodeIndex;
  /** index positions (ascending, i.e. document order) of source-clause matches */
  sourcePos: number[];
  /** `node.id` of every sanitizer-clause match; empty when the rule has no sanitizers */
  sanitizerIds: Set<number>;
  /** sink-clause root types, or null when a sink pattern can match any type */
  sinkTypes: Set<string> | null;
  /**
   * Per sink clause (same order as `ct.sinks`), the index positions where it
   * root-matches — memoized per file ({@link clausePositions}), so nested unit
   * walks and sibling rules sharing a sink pattern test a node once, and the
   * walk only re-runs the matcher (for captures) where a match is known.
   */
  sinkPos: ReadonlySet<number>[];
}

/**
 * Per-file memo of "at which index positions does this clause root-match?",
 * keyed by the COMPILED clause objects. Rule packs share one source set across
 * every rule of a language (extends-sources), and the engine hands out the same
 * compiled pattern object for the same (language, text), so without this every
 * rule re-matched the identical source clauses against every candidate node
 * through the parser bridge — the dominant scan cost once a pack has dozens of
 * rules. Weakly keyed by the index, so nothing outlives the file's tree.
 */
const clauseMemo = new WeakMap<NodeIndex, Map<CompiledPattern, Map<CompiledPattern | null, Int32Array>>>();

/**
 * Per-file memo of selector results (a node's assignment sides, a call's callee
 * and argument list), keyed "<spec index>:<position>". Every rule's walk — and
 * every enclosing unit's re-walk — asks the same node the same question through
 * the parser bridge; the answer depends only on the node and the executor's
 * spec, never on the rule. null records "the selector found nothing".
 */
const selectorMemo = new WeakMap<NodeIndex, Map<string, TsNode | null>>();
function memoSelect(ix: NodeIndex, key: string, compute: () => TsNode | null): TsNode | null {
  let m = selectorMemo.get(ix);
  if (!m) selectorMemo.set(ix, (m = new Map()));
  const hit = m.get(key);
  if (hit !== undefined) return hit;
  const v = compute();
  m.set(key, v);
  return v;
}

/**
 * IDENTIFIER-SHAPED literal leaves of a compiled pattern (not metavariables,
 * not the ellipsis). The matcher compares a pattern leaf to a source node by
 * type and exact text, so a node can only match if every one of these texts
 * occurs among the leaves of its subtree — which makes them an exact
 * PREFILTER: skipping a candidate that lacks one never skips a real match.
 * String and other literals are left out (their quoting/children vary by
 * grammar), so this only ever removes impossible candidates.
 */
const requiredLeafMemo = new WeakMap<CompiledPattern, string[]>();
const IDENT_SHAPE = /^[A-Za-z_$][\w$]*$/;
function requiredLeaves(cp: CompiledPattern): string[] {
  const hit = requiredLeafMemo.get(cp);
  if (hit) return hit;
  const out = new Set<string>();
  walk(cp.root, (n) => {
    if (n.namedChildCount !== 0) return;
    const t = n.text;
    if (t === ELLIPSIS || metavarName(t) !== null || !IDENT_SHAPE.test(t)) return;
    out.add(t);
  });
  const arr = [...out];
  requiredLeafMemo.set(cp, arr);
  return arr;
}

/** Per file: leaf text -> ascending positions of the leaves carrying it. */
const leafTextMemo = new WeakMap<NodeIndex, Map<string, number[]>>();
function leafTextPositions(index: NodeIndex): Map<string, number[]> {
  const hit = leafTextMemo.get(index);
  if (hit) return hit;
  const m = new Map<string, number[]>();
  for (const p of index.leafPos) {
    const t = index.leafText[p];
    if (t === null || t === undefined) continue;
    const list = m.get(t);
    if (list) list.push(p);
    else m.set(t, [p]);
  }
  leafTextMemo.set(index, m);
  return m;
}

/** Some position of `sorted` lies in [from, to). */
function anyInRange(sorted: number[], from: number, to: number): boolean {
  let lo = 0, hi = sorted.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (sorted[mid]! < from) lo = mid + 1; else hi = mid; }
  return lo < sorted.length && sorted[lo]! < to;
}

/** Per file: node type -> ascending positions of the nodes of that type. */
const typePosMemo = new WeakMap<NodeIndex, Map<string, number[]>>();
function typePositions(index: NodeIndex): Map<string, number[]> {
  const hit = typePosMemo.get(index);
  if (hit) return hit;
  const m = new Map<string, number[]>();
  for (let i = 0; i < index.type.length; i++) {
    const t = index.type[i]!;
    const list = m.get(t);
    if (list) list.push(i);
    else m.set(t, [i]);
  }
  typePosMemo.set(index, m);
  return m;
}

/**
 * Per file: positions of the LEAVES in one of the executor's `nameOnlyChildren`
 * positions (ruby: a call's method name) — names, never a read of a local.
 * Empty for an executor that declares none.
 */
const nameOnlyMemo = new WeakMap<NodeIndex, Set<number>>();
function nameOnlyLeaves(index: NodeIndex, support: LanguageSupport | null | undefined): Set<number> {
  const hit = nameOnlyMemo.get(index);
  if (hit) return hit;
  const out = new Set<number>();
  const specs = support?.nameOnlyChildren ?? [];
  if (specs.length > 0) {
    const byType = typePositions(index);
    for (const spec of specs)
      for (const t of spec.types)
        for (const p of byType.get(t) ?? []) {
          const c = selectPath(index.nodes[p]!, spec.field);
          const q = c ? index.pos.get(c.id) : undefined;
          if (q !== undefined && index.size[q] === 1) out.add(q);
        }
  }
  nameOnlyMemo.set(index, out);
  return out;
}

/**
 * Ascending positions of `index` where `cp` COULD root-match: the node's type
 * is the pattern root's (any type for a bare-metavariable root) and its
 * subtree carries every {@link requiredLeaves} text. An exact prefilter — the
 * caller still runs the matcher on each — so a pattern rule visits only these
 * nodes instead of re-walking the whole CST once per pattern.
 */
export function patternCandidates(index: NodeIndex, cp: CompiledPattern): number[] {
  const rootTypes = clauseRootTypes([{ cp, not: null }]);
  const aliases = cp.typeAliases;
  const texts = leafTextPositions(index);
  const required: number[][] = [];
  for (const t of requiredLeaves(cp)) {
    const at = texts.get(t);
    if (!at) return []; // the file never mentions it: no node can match
    required.push(at);
  }
  // Only the nodes of the root type (and of any source type aliased to it) —
  // looked up, not scanned for; a bare-metavariable root takes every node.
  let pool: number[];
  if (rootTypes === null) {
    pool = Array.from({ length: index.type.length }, (_, i) => i);
  } else {
    const byType = typePositions(index);
    pool = [];
    for (const [t, at] of byType) {
      if (rootTypes.has(t) || (aliases?.[t] !== undefined && rootTypes.has(aliases[t]!))) pool.push(...at);
    }
    pool.sort((x, y) => x - y);
  }
  const out: number[] = [];
  for (const i of pool) {
    const end = i + index.size[i]!;
    if (required.every((at) => anyInRange(at, i, end))) out.push(i);
  }
  return out;
}

/** Ascending positions of `index` where `pair` matches at the node root (memoized). */
function clausePositions(index: NodeIndex, pair: ClausePair): Int32Array {
  let byCp = clauseMemo.get(index);
  if (!byCp) clauseMemo.set(index, (byCp = new Map()));
  let byNot = byCp.get(pair.cp);
  if (!byNot) byCp.set(pair.cp, (byNot = new Map()));
  const hit = byNot.get(pair.not);
  if (hit) return hit;
  const rootTypes = clauseRootTypes([pair]);
  const texts = leafTextPositions(index);
  const required: number[][] = [];
  let impossible = false;
  for (const t of requiredLeaves(pair.cp)) {
    const at = texts.get(t);
    if (!at) { impossible = true; break; } // the file never mentions it: no node can match
    required.push(at);
  }
  const out: number[] = [];
  const aliases = pair.cp.typeAliases;
  for (let i = 0; !impossible && i < index.type.length; i++) {
    const t = index.type[i]!;
    if (rootTypes !== null && !rootTypes.has(t) && !(aliases?.[t] !== undefined && rootTypes.has(aliases[t]!))) continue;
    const end = i + index.size[i]!;
    if (!required.every((at) => anyInRange(at, i, end))) continue;
    if (clauseMatches(pair, index.nodes[i]!) !== null) out.push(i);
  }
  const arr = Int32Array.from(out);
  byNot.set(pair.not, arr);
  return arr;
}

/** Whether any sink clause of `ct` matches somewhere in the file (memoized per clause). */
export function hasSinkMatch(index: NodeIndex, ct: CompiledTaint): boolean {
  return ct.sinks.some((s) => clausePositions(index, s).length > 0);
}

/** Builds the per-(rule, file) {@link TaintScan} over an already-flattened tree. */
export function scanTaint(index: NodeIndex, ct: CompiledTaint): TaintScan {
  const sourceSet = new Set<number>();
  for (const s of ct.sources) for (const p of clausePositions(index, s)) sourceSet.add(p);
  // FP tuning R4: `taint.lookups: source` — every stored-data lookup call is a source.
  if (ct.lookups === "source") {
    const info = fileCallInfo(index, ct.lang, ct.summaryOpts);
    for (const site of info?.sites.values() ?? []) if (site.lookup) sourceSet.add(site.pos);
  }
  const sourcePos = [...sourceSet].sort((a, b) => a - b);
  const sanitizerIds = new Set<number>();
  for (const s of ct.sanitizers)
    for (const p of clausePositions(index, s)) {
      const n = index.nodes[p]!;
      if (ct.sanitizerAccept) {
        const caps = clauseMatches(s, n);
        if (!caps || !ct.sanitizerAccept(caps)) continue;
      }
      sanitizerIds.add(n.id);
    }
  const sinkPos = ct.sinks.map((s) => new Set(clausePositions(index, s)));
  return { index, sourcePos, sanitizerIds, sinkTypes: clauseRootTypes(ct.sinks), sinkPos };
}

/** A sink match whose data expression carried taint. */
export interface SinkHit {
  node: TsNode;
  captures: Map<string, TsNode>;
  incoming: Rooted;
  /**
   * G7: further PARAMETER roots reaching the same data, one per distinct
   * `paramIndex` other than `incoming`'s, ascending — filled only under
   * {@link PropagationHooks.allParamRoots}. A sink reading params 0 and 1
   * summarises as two flows, so a caller tainting either links.
   */
  alsoRooted?: Rooted[];
  /** The matching sink clause's own context operators (the driver applies them with the rule's filters). */
  ops?: ContextOperators;
}

/** Optional observers for {@link propagateUnit}; absent hooks mean the walk
 * behaves exactly as the standalone intraprocedural analysis. */
export interface PropagationHooks {
  /**
   * Optional synchronous veto on a sink match's captures (the rule's
   * `constraints`), consulted BEFORE the match's data is taint-checked: a
   * rejected clause neither pays for the taint lookup nor claims the node, so
   * a later sink clause of the same rule can still report there.
   */
  sinkAccept?: (captures: Map<string, TsNode>) => boolean;
  /**
   * Fired when a call argument carries taint. `calleeName` is the rightmost
   * identifier-leaf text of the callee expression (per the executor's
   * identifier node types), so a method call reports the method name and a
   * bare call reports the function name.
   *
   * `argIndex` is POSITIONAL over the named children of the call's argument
   * list, which is not always the source-level argument number. Consumers
   * mapping arguments onto callee parameters must know that:
   *   - an interleaved comment is a named child, so `f(/* c *\/ x)` reports
   *     `x` at index 1 — the common case in real code;
   *   - a spread element occupies one index but supplies an unknown number of
   *     arguments, so every later index is unreliable;
   *   - a tagged template maps the template's own positions onto this index
   *     space rather than the tag's parameters.
   * A consumer that needs exactness should re-derive the position from
   * `callNode` rather than trust `argIndex` past the first such element.
   */
  onTaintedCallArg?(calleeName: string, argIndex: number, incoming: Rooted, callNode: TsNode, argCount?: number, extra?: boolean): void;
  /**
   * G7: also report every further PARAMETER root of a sink's data
   * ({@link SinkHit.alsoRooted}) and of a tainted call argument
   * (`onTaintedCallArg` fired again per extra root, with `extra: true`, after
   * the primary). Off: one root per expression, exactly as before.
   */
  allParamRoots?: boolean;
  /** Fired when an assignment binds a tainted value (`declares`: the executor's spec declares a new local). */
  onTaintedAssignment?(lhs: TsNode, declares: boolean, node: TsNode): void;
}

/**
 * Compiles a rule's taint clauses (sources merged with `extends-sources` for
 * `lang`) through the engine's shared pattern cache. A clause whose `pattern`
 * fails to compile is dropped (warnOnce); a clause whose `pattern-not` fails
 * to compile keeps the clause but ignores the veto (also warnOnce). Never
 * throws.
 */
export async function compileTaint(
  engine: RuleEngine,
  rule: Rule,
  lang: LanguageId,
  extraSources: Map<LanguageId, PatternClause[]>,
  warn: (msg: string) => void,
): Promise<CompiledTaint> {
  const taint = effectiveTaint(rule, extraSources, lang);
  const compileAll = async (clauses: PatternClause[]): Promise<ClausePair[]> => {
    const out: ClausePair[] = [];
    for (const c of clauses) {
      const cp = await engine.compiled(lang, c.pattern);
      if (!cp) {
        engine.warnOnce(
          `${rule.id}\u0000${c.pattern}`,
          `rule ${rule.id}: taint pattern '${c.pattern}' does not parse as ${lang} — skipped`,
          warn,
        );
        continue;
      }
      let not: CompiledPattern | null = null;
      const notSrc = c["pattern-not"];
      if (notSrc) {
        not = await engine.compiled(lang, notSrc);
        if (!not) {
          engine.warnOnce(
            `${rule.id}\u0000${notSrc}`,
            `rule ${rule.id}: taint pattern-not '${notSrc}' does not parse as ${lang} — ignored`,
            warn,
          );
        }
      }
      out.push(hasContextOps(c) ? { cp, not, ops: c } : { cp, not });
    }
    return out;
  };
  const sources = await compileAll(taint.sources.filter((c) => c.taints !== "address-args"));
  const outArgSources = await compileAll(taint.sources.filter((c) => c.taints === "address-args"));
  const sinks = await compileAll(taint.sinks);
  const sanitizers = await compileAll(taint.sanitizers ?? []);
  const sourceObjects = await compileSourceObjects(engine, taint.sources.filter((c) => c.taints !== "address-args"), lang);
  // Route-handler parameters: explicit, or inherited with the pack's sources
  // wherever the executor declares which parameters a framework binds.
  const routeParams = taint.routeParams === true
    || (rule["inherit-sources"] !== false && getLanguageSupport(lang)?.handlerParamSources !== undefined);
  // A sanitizer pattern may name its escaper by a constrained metavariable (`$ESC($X)`).
  // Only sanitizer-only constraints apply: a constraint on a sink metavar ($DATA)
  // filters sinks and must never silently disable an `escape($DATA)` sanitizer.
  const sanitizerConstraints = constraintsForSanitizers(rule);
  const sanitizerRule: Rule = { ...rule, constraints: sanitizerConstraints };
  const sanitizerAccept = sanitizerConstraints.length
    ? (caps: Map<string, TsNode>) => constraintsHold(engine, sanitizerRule, lang, caps, warn)
    : undefined;
  // FP tuning R5 / G1: guard methods named by configuration for this rule's category (`java.ssrf` -> `ssrf`).
  const category = rule.id.includes(".") ? rule.id.slice(rule.id.indexOf(".") + 1) : rule.id;
  const guardNames = new Set<string>(engine.options.taintGuards?.[category] ?? []);
  return {
    sources, sourceObjects, sinks, sanitizers, ...(sanitizerAccept ? { sanitizerAccept } : {}),
    paramAnnotations: new Set(taint.paramAnnotations ?? []), routeParams, outArgSources,
    fieldReadsClean: taint.fieldReadsClean === true, scalarTaint: taint.scalarTaint === true,
    ...(taint.lookups ? { lookups: taint.lookups } : {}),
    guardKinds: new Set(taint.guards ?? []), guardNames, lang,
    summaryOpts: summaryOptions(engine, lang),
  };
}

/**
 * The intraprocedural propagation core (spec §6.2).
 *
 * Walks one unit in document order carrying an `identifier text -> Rooted`
 * map seeded from `roots` (empty for a plain intraprocedural scan; parameter
 * seeds for the interprocedural driver), and returns every sink match whose
 * data expression is tainted. Synchronous and side-effect free apart from the
 * optional `hooks`: rule-level filtering (`passesRuleFilters`) is async and is
 * therefore applied by the caller to the returned hits, not inside the walk.
 *
 * Propagation rules:
 *   - a source-pattern match taints the expression it sits in, and through an
 *     assignment/declarator the names its LHS binds;
 *   - an assignment whose RHS *contains* a tainted identifier or a source
 *     match propagates that taint (plus an assignment trace hop) to every name
 *     its LHS binds — containment covers concatenation, template
 *     interpolation, ternaries and member/call chains, because it is plain AST
 *     descent;
 *   - an assignment whose RHS is clean *clears* any earlier taint on each of
 *     the names its LHS BINDS — never on one the pattern merely reads (see
 *     `patternReadSpecs`);
 *   - a sanitizer pattern matching at the root of an expression on the path
 *     from the tainted node up to the inspected expression kills that flow;
 *   - a sink match reports when its `$DATA` capture (or, absent `$DATA`, the
 *     whole match) is tainted.
 *
 * Language specifics come exclusively from the per-language executor
 * (`getLanguageSupport`): assignment shapes from `assignmentSpecs`,
 * destructuring LHS shapes from `destructurePatternTypes`, name-binding leaves
 * from `bindingIdentifierTypes`, call shapes from `callSpecs`, callee-name
 * leaves from `identifierNodeTypes`. A language whose executor has not landed
 * yet still gets direct source-into-sink detection — there are simply no
 * assignment specs, hence no variable hops. No grammar node type is named here.
 *
 * De-dup: a node claimed by one sink clause is not offered to the remaining
 * clauses of the same unit. Units nest, so the CROSS-unit claim lives in the
 * caller ({@link runTaintRule}).
 *
 * `scan` is an optional per-(rule, file) memo ({@link scanTaint}) so a driver
 * that walks many units of one file pays for the CST descent and the
 * source/sanitizer matching once instead of once per unit. Omitting it is
 * always safe — this builds a private one over `unit` — and changes nothing
 * about the result: every lookup it serves is defined by document order over
 * the same nodes a {@link walk} would have visited.
 */
export function propagateUnit(
  unit: TsNode,
  roots: Map<string, Rooted>,
  ct: CompiledTaint,
  file: string,
  lang: LanguageId,
  hooks?: PropagationHooks,
  scan?: TaintScan,
): SinkHit[] {
  const sc = scan?.index.pos.has(unit.id) ? scan : scanTaint(buildNodeIndex(unit), ct);
  const ix = sc.index;
  const unitPos = ix.pos.get(unit.id)!;
  const unitEnd = unitPos + ix.size[unitPos]!;
  const support = getLanguageSupport(lang);
  const specs = support?.assignmentSpecs ?? [];
  const destrTypes = new Set(support?.destructurePatternTypes ?? []);
  const identTypes = new Set(support?.identifierNodeTypes ?? []);
  const callSpecs = support?.callSpecs ?? [];
  const onTaintedCallArg = hooks?.onTaintedCallArg;
  const allParamRoots = hooks?.allParamRoots === true;
  const commentTypes = support?.commentTypes ?? [];
  const addressOf = support?.addressOf;

  const tainted = new Map<string, Rooted>(roots);
  const hits: SinkHit[] = [];
  // fieldReadsClean: a leaf inside the OBJECT (first named child) of a member access
  // between it and `expr` is a read of another field, not of the tainted value —
  // unless that member access is the CALLEE of a call (`pw.Trim()`): a method
  // call on the tainted value, whose result stays tainted.
  const memberTypes = ct.fieldReadsClean ? new Set(support?.memberAccessTypes ?? []) : null;
  const isCallee = (n: TsNode): boolean => {
    const p = n.parent;
    if (!p) return false;
    return callSpecs.some((cs) => cs.types.includes(p.type) && selectPath(p, cs.calleeField)?.id === n.id);
  };
  /** `expr` is the value at `n` itself, possibly through method calls on it (`pw`, `pw.Trim()`)
   * and single-child wrappers (an initializer clause, an argument, parentheses). */
  const valuePath = (n: TsNode, expr: TsNode): boolean => {
    for (let child = n, cur = n.parent; child.id !== expr.id; child = cur, cur = cur.parent) {
      if (!cur) return false;
      if (cur.namedChildCount === 1) continue;
      const methodReceiver = memberTypes?.has(cur.type) && cur.namedChildren[0]?.id === child.id && isCallee(cur);
      const calledCallee = callSpecs.some((cs) => cs.types.includes(cur!.type) && selectPath(cur!, cs.calleeField)?.id === child.id);
      if (!methodReceiver && !calledCallee) return false;
    }
    return true;
  };
  const readsAnotherField = (leaf: TsNode, expr: TsNode): boolean => {
    if (!memberTypes || memberTypes.size === 0) return false;
    let child = leaf;
    for (let cur = leaf.parent; cur && child !== expr; child = cur, cur = cur.parent) {
      if (memberTypes.has(cur.type) && cur.namedChildren[0]?.id === child.id && !isCallee(cur)) return true;
    }
    return false;
  };
  const claimed = new Set<number>();

  /**
   * FP tuning R3 / R4c: some node on the path from `n` up to `expr` (`expr` itself
   * included only when `inclusive`) puts its child in a NON-VALUE position, per the
   * executor's `nonValuePositions` — a ternary's condition, a comparison, a
   * boolean- or size-returning call. Whatever `n` reads there does not become part
   * of `expr`'s value. Off for a `scalar-taint` rule. Only consulted once a leaf or
   * source is already a hit; the ancestor walk runs over the index's parent array
   * and each ancestor's verdict is computed once per file (see nonValueFacts).
   */
  const nvp = ct.scalarTaint ? undefined : support?.nonValuePositions;
  /**
   * FP tuning R4a / R4: call summaries of this file (callsum.ts) — off for a
   * `scalar-taint` rule, whose summaries would have to keep non-value positions.
   */
  const calls = ct.scalarTaint ? null : fileCallInfo(ix, lang, ct.summaryOpts);
  const lookupClean = ct.lookups === "clean";
  /** Only a call on a receiver of a possibly-project type can resolve across files (callcond.ts). */
  const resolvable = (site: CallSite): boolean => calls!.resolvable(site);
  /** Whether this rule's taint can be conditional at all (it needs the conditions' handles). */
  const conditional = calls !== null;
  /** Expressions a guard call vets (`guard.check(auth.url())`), by text: null = definitely, else the open condition. */
  const guardedExprs = new Map<string, CallCond | null>();
  /** Their text lengths: a node of another length cannot be one (no text read for it). */
  const guardedLens = new Map<number, number>();
  const guardedAt = (q: number): CallCond | null | undefined => {
    if (!guardedLens.has(ix.end[q]! - ix.start[q]!)) return undefined;
    return guardedExprs.get(ix.nodes[q]!.text);
  };
  /**
   * The path from `n` up to `expr` (`expr` itself included only when `inclusive`)
   * still carries `n`'s value: no node on it puts its child in a NON-VALUE position
   * (FP tuning R3 / R4c — a ternary's condition, a comparison, a boolean- or
   * size-returning call), no locally summarized call drops that argument from its
   * result (R4a), no lookup call reads with it (R4, `taint.lookups: clean`), and no
   * guard vets it. A call the file cannot resolve adds an open RETURN condition to
   * `out` (decided across files later); a guard of another file, a GUARD condition.
   * Only consulted once a leaf or source is already a hit; the ancestor walk runs
   * over the index's parent array, each verdict computed once per file.
   */
  /** The kinds a RETURN condition carries: a callee of another file may return only what it checked. */
  const retKinds = ct.guardKinds.size > 0 ? { kinds: [...ct.guardKinds] } : {};
  const pathCarries = (n: TsNode, expr: TsNode, inclusive: boolean, out: CallCond[]): boolean => {
    if (!nvp && !calls && guardedExprs.size === 0) return true;
    const e = ix.pos.get(expr.id);
    let q = ix.pos.get(n.id);
    if (e === undefined || q === undefined) return true;
    const parent = parentPositions(ix);
    const facts = nvp ? nonValueFacts(ix, nvp, callSpecs, calleeName) : null;
    for (; q !== e && q >= 0; q = parent[q]!) {
      if (guardedExprs.size > 0) {
        const g = guardedAt(q);
        if (g === null) return false;
        if (g) out.push(g);
      }
      const par: number = parent[q]!;
      if (par < 0 || (!inclusive && par === e)) return true;
      if (facts && nonValueChild(facts.verdict(par), q)) return false;
      const a: { site: CallSite; index: number } | undefined = calls?.argOf.get(q);
      // A whole-call sink (`inclusive` false) is the call itself: its own arguments are its data.
      if (a && (inclusive || a.site.pos !== e)) {
        // R4: a stored-data lookup returns the store's value — unless it is a project method
        // (resolved here, or across files) whose result carries the argument.
        if (lookupClean && a.site.lookup) {
          const v = calls!.lookupVerdict(a.site, a.index);
          if (v === "clean") return false;
          if (v === "open") { out.push({ kind: "ret", file, ref: callRef(calls!, a.site, a.index, true), lookup: true, ...retKinds }); continue; }
        }
        if (calls!.argClean(q, lookupClean)) return false;
        // A callee that hands the argument back only after checking it (`if (ALLOWED.contains(p))
        // return p;`): clean for a rule that accepts every kind of check on the way.
        const checked = calls!.resultGuard(q, lookupClean);
        if (checked !== null && [...checked].every((k) => ct.guardKinds.has(k))) return false;
        // A guard whose result is used (`URI target = guard.requireFetchable(url)`) returns
        // only what it vetted: the call throws for anything else (R5 / G1).
        if (ct.guardNames.has(a.site.name)) return false;
        if (ct.guardKinds.size > 0) for (const k of calls!.localGuard(a.site, a.index)) if (ct.guardKinds.has(k)) return false;
        if (!conditional) continue;
        const local = calls!.isLocal(a.site);
        const open = !local && resolvable(a.site);
        if ((local && calls!.argConditional(q, lookupClean)) || open) out.push({ kind: "ret", file, ref: callRef(calls!, a.site, a.index), ...(lookupClean ? { lookup: true as const } : {}), ...retKinds });
        if (ct.guardKinds.size > 0 && (open || calls!.hasVia(a.site, a.index)))
          out.push({ kind: "guard", file, ref: callRef(calls!, a.site, a.index), kinds: [...ct.guardKinds] });
      }
    }
    // The inspected expression itself may be what a guard vetted (`uri(a.loginUrl())`).
    if (inclusive && guardedExprs.size > 0 && q === e) {
      const g = guardedAt(e);
      if (g === null) return false;
      if (g) out.push(g);
    }
    return true;
  };

  /**
   * The leaf at position `p` is literal CONTENT, not a variable use: it lies
   * inside a node of one of the executor's `literalNodeTypes` and is not
   * itself one of its `identifierNodeTypes`. A string's text fragment
   * (`"result"`) whose content happens to equal a tainted name is not a read of
   * that name; an interpolated identifier inside a string or template
   * (`"hello $result"`, `` `${result}` ``) is a real leaf of an identifier type
   * and still counts. Only consulted once a leaf's text is already tainted, so
   * the ancestor walk is rare. No grammar fact here: both lists are executor data.
   * A leaf in one of the executor's `nameOnlyChildren` positions (ruby: a call's
   * method name, `Foo.x(...)`) only NAMES something and is no read either.
   */
  const literalTypes = new Set(support?.literalNodeTypes ?? []);
  const nameOnly = nameOnlyLeaves(ix, support);
  const notARead = (p: number): boolean => {
    if (nameOnly.has(p)) return true;
    if (literalTypes.size === 0 || identTypes.has(ix.type[p]!)) return false;
    for (let a = ix.nodes[p]!.parent; a; a = a.parent)
      if (literalTypes.has(a.type)) return true;
    return false;
  };

  /** A sanitizer pattern matches at the root of `n` (precomputed by `scanTaint`). */
  const sanitized = (n: TsNode): boolean => sc.sanitizerIds.has(n.id);
  /** Some node on the path `n` -> `expr` (inclusive) is a sanitizer call. */
  const sanitizedPath = (n: TsNode, expr: TsNode): boolean => {
    if (sc.sanitizerIds.size === 0) return false; // rule has no sanitizers: no path can be one
    for (let cur: TsNode | null = n; cur && cur !== expr.parent; cur = cur.parent)
      if (sanitized(cur)) return true;
    return false;
  };

  /**
   * E1: positions (per detached type, ascending) of the nodes of the executor's
   * `detachedOperands` types, or null when it declares none — the common case,
   * which leaves {@link taintOf} exactly as it was. No node type is named here.
   */
  const detached = support?.detachedOperands;
  const detachedPos: number[][] | null = (() => {
    if (!detached || detached.types.length === 0) return null;
    const byType = typePositions(ix);
    const out = detached.types.map((t) => byType.get(t)).filter((a): a is number[] => a !== undefined);
    return out.length > 0 ? out : null;
  })();
  /** The operand the node at position `d` stands for, when it lies in this unit (resolution memoised per file). */
  const detachedAt = (d: number): TsNode | null => {
    const r = memoSelect(ix, `d:${d}`, () => detached!.resolve(ix.nodes[d]!));
    if (!r) return null;
    const q = ix.pos.get(r.id);
    // In this unit only: a walk over a private unit index must see what a file index sees.
    return q !== undefined && q >= unitPos && q < unitEnd && q !== d ? r : null;
  };
  /**
   * Incoming taint inside a detached `operand` (E1), searched like {@link taintOf}
   * searches its expression: rule sources first, then tainted leaves — only
   * identifier leaves when `identOnly`. `lead` holds the conditions of the path
   * from the detached node up to the inspected expression; one level only (an
   * operand's own detached nodes are not followed).
   */
  const detachedTaint = (
    operand: TsNode, lead: readonly CallCond[], identOnly: boolean, dValue: boolean,
    consider: (base: Rooted, conds: CallCond[]) => Rooted | null,
  ): Rooted | null => {
    const { from, to } = subtreeRange(ix, operand);
    const conds: CallCond[] = [];
    for (let k = lowerBoundPos(sc.sourcePos, from); k < sc.sourcePos.length; k++) {
      const p = sc.sourcePos[k]!;
      if (p >= to) break;
      const n = ix.nodes[p]!;
      conds.length = 0;
      if (sanitizedPath(n, operand) || !pathCarries(n, operand, true, conds)) continue;
      const r = consider({ steps: [step(file, n, "source")], paramIndex: null, ...(memberTypes ? { holdsValue: dValue && valuePath(n, operand) } : {}) }, [...lead, ...conds]);
      if (r) return r;
    }
    if (tainted.size === 0) return null;
    for (let k = lowerBoundPos(ix.leafPos, from); k < ix.leafPos.length; k++) {
      const p = ix.leafPos[k]!;
      if (p >= to) break;
      const hit = tainted.get(ix.leafText[p]!);
      if (!hit || (identOnly && !identTypes.has(ix.type[p]!)) || notARead(p)) continue;
      const n = ix.nodes[p]!;
      conds.length = 0;
      if (sanitizedPath(n, operand) || !pathCarries(n, operand, true, conds)) continue;
      let r: Rooted | null;
      if (!memberTypes) r = consider(hit, [...lead, ...conds]);
      else if (!hit.holdsValue && readsAnotherField(n, operand)) continue;
      else r = consider({ ...hit, holdsValue: hit.holdsValue === true && dValue && valuePath(n, operand) }, [...lead, ...conds]);
      if (r) return r;
    }
    return null;
  };

  /**
   * Incoming taint for `expr` if anything tainted reaches it unsanitized, else
   * null. A sanitizer-wrapped occurrence is skipped rather than aborting the
   * search, so `sanitize(a) + b` still reports through `b`.
   *
   * Candidates are rule-source matches under `expr` (document order, found by
   * range lookup over `sc.sourcePos`), then tainted LEAVES (over the leaf
   * positions); a match with the same start but a wider end is an ANCESTOR of
   * `expr` and is skipped.
   *
   * ONE ROOT PER EXPRESSION, AND A RULE SOURCE WINS. The source search runs
   * first, so an expression reached by BOTH a rule source and a tainted root
   * (a seeded parameter, say) is reported as source-rooted only — there is no
   * second, root-rooted `Rooted` for the same node. That is deliberate for the
   * intraprocedural pass, where a source-rooted hit is the stronger finding,
   * but it has an interprocedural cost worth knowing before it is rediscovered
   * as a bug: in `collectFileFacts`'s summary pass, a sink like
   * `{ $where: `${p} ${req.query.a}` }` yields a source-rooted hit, which that
   * pass filters out (it keeps `incoming.paramIndex !== null`), so parameter
   * `p` gets NO `to-sink` flow and the linker cannot report that sink for any
   * caller. The sink is still reported intraprocedurally, with the identical
   * fingerprint, so nothing is lost for THIS file; what is lost is the flow's
   * visibility to other callers. Accepted v1 imprecision; fixing it means
   * emitting one hit per distinct root rather than per node.
   *
   * G7: with a `skip` set, only PARAMETER roots outside `skip` are candidates
   * (rule sources and the skipped parameters are passed over). The
   * `allParamRoots` walk uses it, through {@link moreParamRoots}, to find every
   * further parameter reaching a parameter-rooted sink / call argument.
   *
   * CONDITIONAL TAINT (FP tuning R4a / R5). A candidate whose path crosses a call
   * or a guard only another file can decide carries those conditions; the first
   * UNCONDITIONAL candidate wins outright, otherwise every conditional candidate
   * is an alternative of the result (`Rooted.alts`), cut later only if all are.
   */
  const taintOf = (expr: TsNode, inclusive = true, skip?: ReadonlySet<number>): Rooted | null => {
    if (sanitized(expr)) return null;
    let first: Rooted | null = null;
    const alts: CallCond[][] = [];
    let unbounded = false;
    /** The candidate itself when unconditional (the search ends), else null after recording its alternatives. */
    const consider = (base: Rooted, conds: CallCond[]): Rooted | null => {
      // G7 `skip` search: only a parameter root not found yet is a candidate.
      if (skip && (base.paramIndex === null || skip.has(base.paramIndex))) return null;
      if (conds.length === 0 && !base.alts) return base;
      first ??= base;
      if (!unbounded) {
        for (const a of base.alts ?? [[]]) alts.push([...a, ...conds].slice(0, MAX_CONDS));
        if (alts.length > MAX_ALTS) unbounded = true;
      }
      return null;
    };
    const conds: CallCond[] = [];
    {
      const { from, to, exact } = subtreeRange(ix, expr);
      for (let k = lowerBoundPos(sc.sourcePos, from); k < sc.sourcePos.length; k++) {
        const p = sc.sourcePos[k]!;
        if (p >= to) break;
        if (!exact && ix.end[p]! > expr.endIndex) continue; // ancestor, not a node under expr
        const n = ix.nodes[p]!;
        conds.length = 0;
        if (sanitizedPath(n, expr) || !pathCarries(n, expr, inclusive, conds)) continue;
        const r = consider({ steps: [step(file, n, "source")], paramIndex: null, ...(memberTypes ? { holdsValue: valuePath(n, expr) } : {}) }, conds);
        if (r) return r;
      }
    }
    if (tainted.size > 0) {
      const { from, to, exact } = subtreeRange(ix, expr);
      for (let k = lowerBoundPos(ix.leafPos, from); k < ix.leafPos.length; k++) {
        const p = ix.leafPos[k]!;
        if (p >= to) break;
        if (!exact && ix.end[p]! > expr.endIndex) continue;
        const hit = tainted.get(ix.leafText[p]!);
        if (!hit || notARead(p) || sanitizedPath(ix.nodes[p]!, expr)) continue;
        conds.length = 0;
        if (!pathCarries(ix.nodes[p]!, expr, inclusive, conds)) continue;
        let r: Rooted | null;
        if (!memberTypes) r = consider(hit, conds);
        // A name holding the secret itself: a member read on it (`pw.Length`) still reads it.
        else if (!hit.holdsValue && readsAnotherField(ix.nodes[p]!, expr)) continue;
        else r = consider({ ...hit, holdsValue: hit.holdsValue === true && valuePath(ix.nodes[p]!, expr) }, conds);
        if (r) return r;
      }
    }
    // E1: DETACHED OPERANDS. A node of an executor-declared type under `expr`
    // stands for an operand it does not contain (see LanguageSupport.detachedOperands);
    // that operand is searched as if it sat where the node does. Independent of
    // the leaf search above, which discards a node of a literal type as literal
    // content — the detached operand is what carries the value.
    if (detachedPos) {
      const { from, to, exact } = subtreeRange(ix, expr);
      for (const at of detachedPos) {
        for (let k = lowerBoundPos(at, from); k < at.length; k++) {
          const d = at[k]!;
          if (d >= to) break;
          if (!exact && ix.end[d]! > expr.endIndex) continue;
          const operand = detachedAt(d);
          if (!operand) continue;
          const dn = ix.nodes[d]!;
          const lead: CallCond[] = [];
          // the path from the detached node up to `expr`, then from a candidate up to the operand
          if (sanitizedPath(dn, expr) || !pathCarries(dn, expr, inclusive, lead)) continue;
          // A literal stands for its operand's TEXT: only identifier leaves in it are reads.
          const identOnly = literalTypes.has(ix.type[d]!);
          const dValue = memberTypes ? valuePath(dn, expr) : false;
          const r = detachedTaint(operand, lead, identOnly, dValue, consider);
          if (r) return r;
        }
      }
    }
    if (!first) return null;
    const base: Rooted = first;
    if (unbounded) return withoutAlts(base);
    return { ...base, alts };
  };

  /**
   * Fix round 1 (Task 10 Ruling A): `rhs` is the BARE source object itself
   * (e.g. `req.query`, structurally — no property access), root-matching one
   * of `ct.sourceObjects`. Semantically exact, not over-taint: `const { a } =
   * req.query` really does mean `const a = req.query.a`, so this earns the
   * same "source" trace step a direct `req.query.a` match would. Deliberately
   * NOT folded into {@link taintOf}: it only applies at a destructuring LHS
   * (checked by the caller), never to a plain alias (`const q = req.query`),
   * which stays out of v1 scope — see the doc comment on {@link runTaintRule}.
   */
  const objectSourceOf = (rhs: TsNode): Rooted | null => {
    if (sanitized(rhs)) return null;
    for (const pair of ct.sourceObjects) if (clauseMatches(pair, rhs)) return { steps: [step(file, rhs, "source")], paramIndex: null };
    return null;
  };

  /**
   * Names an assignment LHS binds: itself for a plain target, or every
   * binding leaf under it for a destructuring pattern (field-INsensitive, see
   * the imprecision note on {@link runTaintRule}). Read-position identifiers
   * inside the pattern are excluded by {@link bindingLeafNames}.
   */
  const bindNames = (lhs: TsNode): string[] =>
    destrTypes.has(lhs.type) ? bindingLeafNames(lhs, lang) : [lhs.text];

  /** LAST identifier leaf under a callee expression, so a member call yields
   * the method name rather than the receiver. Null when there is none. Memoized
   * per file: every rule's walk asks for the same call's name. */
  const calleeName = (callee: TsNode): string | null => calleeNameIn(ix, callee, identTypes);

  /**
   * Incoming taint of a sink matched as a WHOLE (no `$DATA`): the node itself —
   * or, when the match left out executor-declared omittable children (a ruby
   * call's trailing block), only the children the pattern compared, so taint
   * read inside the omitted block does not count as the sink's data.
   */
  const wholeTaint = (n: TsNode, cp: CompiledPattern, skip?: ReadonlySet<number>): Rooted | null => {
    const kept = rootComparedChildren(cp, n);
    if (!kept) return taintOf(n, false, skip);
    if (sanitized(n)) return null;
    for (const c of kept) {
      if (commentTypes.includes(c.type)) continue;
      const r = taintOf(c, true, skip);
      if (r) return r;
    }
    return null;
  };

  // NESTED FUNCTIONS ARE SCOPES FOR THIS WALK. The walk descends into nested
  // function bodies (that is what makes a closure over a tainted outer local
  // report), but what a nested body BINDS must not outlive it: on leaving the
  // body the name map is restored to what it was on entry. Otherwise every
  // sibling function under a module-level unit (python, js) shares one name
  // space — `os = request.POST.get(...)` in one view tainted `os.path.join`
  // in another — and an inner shadowing declaration cleared the outer name.
  // Positions are pre-order, so a body occupies [p, p + size).
  //
  // SCOPE GATES (LanguageSupport.scopeGates) are stricter: a gate body sees no
  // outer name on entry and nothing it writes outlives it, except the names the
  // executor says cross gates (names that are not locals). A gate type need not
  // be a function type (ruby: a `class` body is a gate but not a unit).
  const fnTypes = new Set(support?.functionNodeTypes ?? []);
  const gateTypes = new Set(support?.scopeGates?.types ?? []);
  // A flag-stripped copy: `test` on a /g or /y regex is stateful (lastIndex).
  const crossesRe = support?.scopeGates?.crosses;
  const crosses = crossesRe ? new RegExp(crossesRe.source, crossesRe.flags.replace(/[gy]/g, "")) : null;
  const crossesGate = (name: string): boolean => crosses !== null && crosses.test(name);
  type Scope = { end: number; saved: Map<string, Rooted>; declared: Set<string>; gate: boolean };
  const scopes: Scope[] = [];

  /** Binds `names` to `incoming` (clean: cleared), declaring them in `scope` when given. */
  const bind = (names: readonly string[], incoming: Rooted | null, n: TsNode, scope: Scope | undefined): void => {
    for (const name of names) {
      if (scope) scope.declared.add(name);
      // reassignment with a clean value clears any earlier taint on the name
      if (incoming)
        tainted.set(name, {
          steps: [...incoming.steps, step(file, n, `assignment to ${name}`)],
          paramIndex: incoming.paramIndex,
          ...(incoming.holdsValue ? { holdsValue: true } : {}),
          ...(incoming.alts ? { alts: incoming.alts } : {}),
        });
      else tainted.delete(name);
    }
  };

  // E2: NESTED-SCOPE TARGETS (see AssignmentSpec). A path lhs that lands inside
  // a nested function node under the matched one (ruby: a block's parameters,
  // reached from its call) binds in THAT scope. Pre-order visits the matched
  // node first, so its rhs is read there — in the state the receiver is
  // evaluated in — and the binding waits here, keyed by the scope node's
  // position, until the walk ENTERS that scope; it is then a declaration of
  // the scope: it shadows an outer name inside it and reverts on leaving it.
  const pendingBinds = new Map<number, { lhs: TsNode; names: string[]; incoming: Rooted | null; n: TsNode }[]>();
  /** Position of the innermost scope node strictly between `i` and its descendant `lhs`, or -1. */
  const scopeBelow = (i: number, lhs: TsNode): number => {
    const at = ix.pos.get(lhs.id);
    if (at === undefined) return -1;
    const parent = parentPositions(ix);
    for (let q = parent[at]!; q > i; q = parent[q]!) if (fnTypes.has(ix.type[q]!)) return q;
    return -1;
  };

  // FP tuning R5 / G1: GUARDS. A call in statement position that vets a tainted
  // name (`validateTable(t);`, `guard.requireSafeTarget(url, CTX);`) clears it —
  // or, when only another file can tell whether the callee is a guard, makes its
  // taint conditional on that — until the end of the block holding the call; an
  // `if` whose failure branch throws or returns after an allow-list check clears
  // the checked name the same way after the `if`. A guard is a summarized one of
  // a kind the rule accepts (`taint.guards`), or a method named by configuration
  // (`sast.taintGuards.<category>`). Expressions (`auth.url()`) are vetted by text.
  const restores: { end: number; name: string; old: Rooted; now: Rooted | undefined }[] = [];
  const exprRestores: { end: number; text: string; len: number }[] = [];
  const restoreGuards = (i: number): void => {
    for (let k = restores.length - 1; k >= 0; k--) {
      const r = restores[k]!;
      if (r.end > i) continue;
      if (tainted.get(r.name) === r.now) tainted.set(r.name, r.old);
      restores.splice(k, 1);
    }
    for (let k = exprRestores.length - 1; k >= 0; k--) {
      if (exprRestores[k]!.end > i) continue;
      const { text, len } = exprRestores[k]!;
      guardedExprs.delete(text);
      const n = (guardedLens.get(len) ?? 1) - 1;
      if (n > 0) guardedLens.set(len, n);
      else guardedLens.delete(len);
      exprRestores.splice(k, 1);
    }
  };
  /** Clears (`cond` null) or conditions the taint of what `arg` vets, until position `end`. */
  const vet = (arg: TsNode, end: number, cond: CallCond | null): void => {
    if (arg.namedChildCount === 0 && identTypes.has(arg.type)) {
      const old = tainted.get(arg.text);
      if (!old) return;
      const now = cond ? withCond(old, cond) : undefined;
      if (now) tainted.set(arg.text, now);
      else tainted.delete(arg.text);
      restores.push({ end, name: arg.text, old, now });
      return;
    }
    if (!taintOf(arg) || guardedExprs.get(arg.text) === null) return;
    guardedExprs.set(arg.text, cond);
    const len = arg.endIndex - arg.startIndex;
    guardedLens.set(len, (guardedLens.get(len) ?? 0) + 1);
    exprRestores.push({ end, text: arg.text, len });
  };
  const applyGuards = (i: number): void => {
    const site = calls!.sites.get(i);
    if (site?.statement) {
      const named = ct.guardNames.has(site.name);
      site.args.forEach((a, j) => {
        if (a < 0) return;
        // Nothing tainted to vet (a plain name the walk holds no taint for): no work at all.
        if (ix.size[a] === 1 && identTypes.has(ix.type[a]!) && !tainted.has(ix.leafText[a]!)) return;
        let cond: CallCond | null | undefined; // undefined: this call vets nothing
        if (named) cond = null;
        else if (ct.guardKinds.size > 0) {
          if ([...calls!.localGuard(site, j)].some((k) => ct.guardKinds.has(k))) cond = null;
          else if ((!calls!.isLocal(site) && resolvable(site)) || calls!.hasVia(site, j))
            cond = { kind: "guard", file, ref: callRef(calls!, site, j), kinds: [...ct.guardKinds] };
        }
        if (cond !== undefined) vet(ix.nodes[a]!, calls!.scopeEnd(site), cond);
      });
    }
    for (const g of calls!.ifGuards.get(i) ?? []) for (const c of g.checked) if (ct.guardKinds.has(c.kind)) vet(ix.nodes[c.pos]!, g.scopeEnd, null);
  };
  const guarding = calls !== null && (ct.guardKinds.size > 0 || ct.guardNames.size > 0);

  // Document order over the unit's contiguous index slice — the identical
  // sequence `walk(unit, ...)` produced, without re-entering the CST.
  for (let i = unitPos; i < unitEnd; i++) {
    const n = ix.nodes[i]!;
    const nodeType = ix.type[i]!;
    while (scopes.length > 0 && scopes[scopes.length - 1]!.end <= i) {
      const left = scopes.pop()!;
      // Names the body DECLARED revert to their outer state; a plain write to an
      // outer variable (a callback assigning `cmd = …`) carries out. Out of a
      // gate, only a name that crosses gates carries out.
      const inner = new Map(tainted);
      tainted.clear();
      for (const name of new Set([...left.saved.keys(), ...inner.keys()])) {
        const revert = left.gate ? !crossesGate(name) : left.declared.has(name);
        const v = revert ? left.saved.get(name) : inner.get(name);
        if (v) tainted.set(name, v);
      }
    }
    if (restores.length > 0 || exprRestores.length > 0) restoreGuards(i);
    const gate = gateTypes.has(nodeType);
    if (i !== unitPos && (gate || fnTypes.has(nodeType))) {
      const scope: Scope = { end: i + ix.size[i]!, saved: new Map(tainted), declared: new Set(), gate };
      scopes.push(scope);
      // Into a gate, no outer local is visible.
      if (gate) for (const name of [...tainted.keys()]) if (!crossesGate(name)) tainted.delete(name);
      const binds = pendingBinds.get(i);
      if (binds) {
        pendingBinds.delete(i);
        for (const b of binds) {
          if (b.incoming) hooks?.onTaintedAssignment?.(b.lhs, true, b.n);
          bind(b.names, b.incoming, b.n, scope);
        }
      }
    }
    for (let si = 0; si < specs.length; si++) {
      const spec = specs[si]!;
      if (!spec.types.includes(nodeType)) continue;
      const lhs = memoSelect(ix, `a${si}l:${i}`, () => selectPath(n, spec.lhs));
      const rhs = memoSelect(ix, `a${si}r:${i}`, () => selectPath(n, spec.rhs));
      // A bare lhs is a direct child: never a nested-scope target, no lookup at all.
      const owner = lhs && Array.isArray(spec.lhs) ? scopeBelow(i, lhs) : -1;
      if (lhs && owner >= 0) {
        if (rhs && rhs.startIndex === lhs.startIndex && rhs.endIndex === lhs.endIndex) continue;
        // No rhs (a receiver-less block call): the names are still fresh locals of the scope, clean.
        const incoming = !rhs || fnTypes.has(rhs.type)
          ? null
          : taintOf(rhs) ?? (destrTypes.has(lhs.type) ? objectSourceOf(rhs) : null);
        const list = pendingBinds.get(owner) ?? [];
        list.push({ lhs, names: bindNames(lhs), incoming, n });
        pendingBinds.set(owner, list);
        continue;
      }
      if (!lhs || !rhs) continue;
      // SELF-ASSIGNMENT: the two selectors resolved to the SAME node, so the
      // matched construct relates a name to itself and carries no information
      // about its taint in any grammar. Skipping is language-neutral, and
      // no executor's specs produce it on a well-formed assignment — it arises
      // only where a spec's rhs FALLS BACK onto the lhs because the construct
      // has no right-hand side at all (a kotlin `var z: String` addressed by a
      // from-the-end index; see kotlin.ts). Treating it as a real assignment
      // is not the harmless no-op it looks like: `bindNames` and `taintOf`
      // read the SAME subtree through different lenses, so a type annotation
      // inside the lhs becomes both a bound name and a taint-carrying leaf,
      // which fabricates taint on a name that merely shares a spelling.
      if (rhs.startIndex === lhs.startIndex && rhs.endIndex === lhs.endIndex) continue;
      // A destructuring LHS gets a second chance at a bare source-object RHS
      // (`const { a } = req.query`) when the ordinary property-access search
      // (taintOf) finds nothing — see objectSourceOf's doc comment.
      // A FUNCTION VALUE is code, not data: `const f = () => req.x` binds a
      // function whose body is analyzed as its own unit, so the name `f` must
      // not become tainted (it then leaks by name into unrelated sinks).
      const incoming = fnTypes.has(rhs.type)
        ? null
        : taintOf(rhs) ?? (destrTypes.has(lhs.type) ? objectSourceOf(rhs) : null);
      const scope = spec.declares ? scopes[scopes.length - 1] : undefined;
      if (incoming) hooks?.onTaintedAssignment?.(lhs, spec.declares === true, n);
      bind(bindNames(lhs), incoming, n, scope);
    }

    // Plan 12: out-argument sources — a matching call taints its `&x` operands.
    if (ct.outArgSources.length > 0 && addressOf) {
      for (let ci = 0; ci < callSpecs.length; ci++) {
        const cs = callSpecs[ci]!;
        if (!cs.types.includes(nodeType)) continue;
        if (!ct.outArgSources.some((pair) => clauseMatches(pair, n))) continue;
        const args = memoSelect(ix, `c${ci}a:${i}`, () => selectPath(n, cs.argsField));
        for (const arg of args?.namedChildren ?? []) {
          if (!addressOf.types.includes(arg.type) || arg.childForFieldName("operator")?.text !== addressOf.operator) continue;
          const operand = selectPath(arg, addressOf.operandSelector);
          if (operand) tainted.set(operand.text, { steps: [step(file, n, "source")], paramIndex: null });
        }
      }
    }

    if (onTaintedCallArg) {
      for (let ci = 0; ci < callSpecs.length; ci++) {
        const cs = callSpecs[ci]!;
        if (!cs.types.includes(nodeType)) continue;
        const callee = memoSelect(ix, `c${ci}f:${i}`, () => selectPath(n, cs.calleeField));
        const args = memoSelect(ix, `c${ci}a:${i}`, () => selectPath(n, cs.argsField));
        if (!callee || !args) continue;
        const name = calleeName(callee);
        if (!name) continue;
        const argList = args.namedChildren;
        // FP tuning R6: the call's argument count, for an executor that declares arity.
        const argCount = support?.arity ? argList.filter((a) => !commentTypes.includes(a.type)).length : undefined;
        argList.forEach((arg, i) => {
          const incoming = taintOf(arg);
          if (!incoming) return;
          onTaintedCallArg(name, i, incoming, n, argCount);
          if (allParamRoots) for (const r of moreParamRoots(incoming, (skip) => taintOf(arg, true, skip))) onTaintedCallArg(name, i, r, n, argCount, true);
        });
      }
    }

    // `sinkTypes` only skips nodes no sink clause could match at all (see
    // clauseRootTypes) — never a node the matcher would have accepted.
    if (sc.sinkTypes === null || sc.sinkTypes.has(nodeType)) {
      for (let k = 0; k < ct.sinks.length; k++) {
        if (claimed.has(ix.start[i]!)) break;
        if (!sc.sinkPos[k]!.has(i)) continue; // memoized: this clause does not match here
        const captures = clauseMatches(ct.sinks[k]!, n);
        if (!captures) continue;
        if (hooks?.sinkAccept && !hooks.sinkAccept(captures)) continue;
        // A sink matched as a whole (no $DATA) is not vetoed by its own name / shape.
        const data = captures.get(DATA_METAVAR);
        const search = (skip?: ReadonlySet<number>): Rooted | null => data ? taintOf(data, true, skip) : wholeTaint(n, ct.sinks[k]!.cp, skip);
        const incoming = search();
        if (!incoming) continue;
        const more = allParamRoots ? moreParamRoots(incoming, search) : [];
        const also = more.length > 0 ? { alsoRooted: more } : {};
        const ops = ct.sinks[k]!.ops;
        if (ops) {
          // Its context may still veto it (checked later, async): it does not
          // claim the node, so a later sink clause can still report there.
          hits.push({ node: n, captures, incoming, ...also, ops });
          continue;
        }
        claimed.add(ix.start[i]!);
        hits.push({ node: n, captures, incoming, ...also });
      }
    }
    if (guarding) applyGuards(i);
  }

  return hits;
}

/**
 * Intraprocedural taint analysis (spec §6.2, v1): compile the rule's clauses,
 * run {@link propagateUnit} over every function unit with no roots and no
 * hooks, then turn each surviving sink hit into a finding.
 *
 * STANDALONE ENTRY POINT. `RuleEngine.analyzeFile` does NOT come through here:
 * it drives `summary.ts`'s `collectRuleFacts`, which produces these same
 * findings out of the walk it has to do for the interprocedural seeds anyway
 * (identical inputs — no roots, same unit, same clauses). This remains the
 * findings-only path for an embedder that wants no facts, and the two must
 * stay behaviourally identical; the engine's taint tests pin both.
 *
 * Accepted v1 imprecision (documented, not accidental):
 *   - taint is keyed by identifier *text* within a unit; a nested function is
 *     its own unit, and an enclosing unit's walk still descends into it (that
 *     is what makes closures over a tainted local report). A nested function
 *     body is a SCOPE for that walk (Plan 7): what it binds is dropped when
 *     the walk leaves it, so sibling functions under one module-level unit no
 *     longer share a name space and an inner shadowing declaration no longer
 *     clears the outer name. Within ONE function body, shadowing by an inner
 *     block (`{ let x = ... }`) is still not modelled.
 *   - "is this node a variable use?" is `namedChildCount === 0` — a leaf —
 *     EXCEPT a leaf inside one of the executor's `literalNodeTypes` that is not
 *     itself one of its `identifierNodeTypes`: that is literal content, so a
 *     string whose text equals a tainted variable name (`"result" => "ok"`
 *     beside a tainted `$result`) no longer matches, while an interpolated
 *     identifier (`"hello $result"`, `` `${result}` ``) still does. Still
 *     language-neutral (both lists are executor data) and still errs towards
 *     more findings for any leaf outside a declared literal.
 *   - Destructuring is now tracked, but field-INsensitively, an accepted
 *     FALSE POSITIVE replacing the former silent false negative: every binding
 *     leaf under a destructuring LHS takes the taint of the WHOLE right-hand
 *     side, so `const { a, b } = mixed` taints both `a` and `b` whenever
 *     anything reachable inside `mixed` is tainted, regardless of which field
 *     actually carried it. Symmetrically, a clean RHS clears every one of
 *     those names. Modelling per-field flow needs an object model this
 *     analysis deliberately does not have. Identifiers a pattern only READS
 *     (default values, computed keys, subscript/attribute targets) are
 *     excluded from binding via the executor's `patternReadSpecs`, so they are
 *     never cleared by a clean right-hand side — but a container target such
 *     as Python's `obj[k] = tainted` still does not taint `obj`, for the same
 *     missing object model.
 *   - A source pattern that ends in a metavariable property (`req.query.$X`)
 *     needs a real property access on the right-hand side EXCEPT through
 *     destructuring (Task 10 Ruling A, fix round 1): `compileTaint` also
 *     compiles the pattern's OBJECT PREFIX (`req.query.$X` -> `req.query`)
 *     into `CompiledTaint.sourceObjects`, and a destructuring LHS whose RHS
 *     root-matches one of those treats every bound name as source-rooted —
 *     `const { cmd } = req.query` now fires, semantically exactly (it IS
 *     `const cmd = req.query.cmd`). A PLAIN alias of the whole object
 *     (`const q = req.query; exec(q.x)`) is still out of v1 scope: only a
 *     destructuring LHS triggers the object-source check (see
 *     `objectSourceOf`), so assigning the bare source object to a
 *     non-destructured name does not itself taint that name.
 *   - This new entry point widens the PRE-EXISTING leaf-text-keying FALSE
 *     POSITIVE noted above ("is this node a variable use?" is a leaf-text
 *     match): before Ruling A, reaching it via `req.query` required an
 *     actual `req.query.<name>` property access per bound name, so an
 *     unrelated variable sharing that exact name was a narrow coincidence.
 *     `const { id } = req.query` now taints `id` from a single destructure
 *     with no per-property access at all, so any later leaf named `id` —
 *     `row.id`, a different function's local, an object literal key that
 *     happens to read as a bare identifier — is far more reachable than
 *     before. Cost accepted, not fixed here; a real binding/scope model
 *     would close it.
 *   - `objectSourceOf` only root-matches the RHS of the destructuring
 *     assignment itself: `const { a } = pick(req.query)` is a FALSE
 *     NEGATIVE, because the RHS is a call expression wrapping the source
 *     object, not the source object at its root. Matches the matcher's
 *     existing all-or-nothing structural comparison; no partial/contained
 *     match is attempted for this check (unlike `taintOf`'s `firstUnder`
 *     search, which this deliberately does not reuse — see `objectSourceOf`).
 *   - Parameter bindings are not seeded from CALL SITES here. This function is
 *     a façade over `collectRuleFacts` (summary.ts), whose findings pass seeds
 *     `propagateUnit` with `annotationRoots` ONLY — the rule's
 *     `param-annotation` sources, which are source-rooted because the
 *     annotation itself is the origin. Nothing seeds a parameter because some
 *     caller passed tainted data into it: that stays the interprocedural
 *     pass's job (the summary pass's `paramBindings` roots, joined to a
 *     caller's `CallArgSeed` by `linkAcrossFiles`), and a findings-only caller
 *     of this function discards those facts.
 */
export async function runTaintRule(
  engine: RuleEngine,
  rule: Rule,
  extraSources: Map<LanguageId, PatternClause[]>,
  file: string,
  lang: LanguageId,
  root: TsNode,
  warn: (msg: string) => void,
): Promise<Finding[]> {
  // A FAÇADE over the one driver, not a second implementation of it. This used
  // to walk the units itself, which meant the findings path existed twice —
  // here and in `collectRuleFacts` — with nothing but inspection keeping the
  // two in step (runner.test.ts now asserts their equality instead).
  //
  // The import is DYNAMIC so the static dependency direction stays one-way:
  // summary.ts (the driver) depends on this module (the core), never the
  // reverse. Nothing inside the engine calls this, so the one-off module
  // resolution is not on any hot path.
  //
  // It pays for the driver's parameter-rooted summary pass and then discards
  // the facts. That is the deliberate trade: a findings-only caller does a
  // little redundant work in exchange for there being exactly one definition
  // of what a taint finding is.
  const { prepareFileScan, collectRuleFacts } = await import("./summary.js");
  const ctx = prepareFileScan(file, lang, root);
  return (await collectRuleFacts(engine, rule, extraSources, ctx, true, warn)).findings;
}
