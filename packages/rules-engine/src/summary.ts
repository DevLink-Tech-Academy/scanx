import type { Finding, TraceStep } from "@scanx-sec/core";
import { routeFacts } from "./routes.js";
import type { LanguageId } from "@scanx-sec/parser";
import type { Rule, PatternClause } from "./schema.js";
import type { RuleEngine } from "./runner.js";
import {
  annotatedParams, boundHandlerParams, buildNodeIndex, callReceiverType, possibleEnumParamType, unitArity, enclosingFunctionName, functionUnitPositions, isScalarTypedParam, line, paramBindings,
  selectPath, traceStep, unitNames, type NodeIndex, type TsNode, type UnitArity,
} from "./ast.js";
import { getLanguageSupport } from "./languages/index.js";
import type { ClassFact, ViewRender, ViewRenderSite } from "./languages/types.js";
import { constraintsHold, contextHolds, hasContextOps, passesRuleFilters } from "./filters.js";
import { norm } from "./matcher.js";
import { fileCallInfo, type CallableFact, type CallCond } from "./callsum.js";
import {
  compileTaint, propagateUnit, scanTaint, hasSinkMatch, summaryOptions, DATA_METAVAR,
  type CompiledTaint, type Rooted, type SinkHit,
} from "./taint.js";

/**
 * Interprocedural PASS 1 (spec §6.3): per-file, per-rule facts that let a
 * later linking pass (Tasks 7-8) join a tainted call argument in one file to a
 * parameter-to-sink flow in another, WITHOUT either file's CST.
 *
 * Every field of every record below is plain data — strings, numbers and
 * TraceSteps whose snippets were copied eagerly — so the per-file tree can be
 * (and is) deleted the moment `collectFileFacts` returns. No `TsNode` ever
 * escapes this module.
 *
 * Two accepted v1 imprecisions, both inherited from the propagation core:
 *
 *  1. ARGUMENT INDEX IS BEST-EFFORT. `argIndex` is the positional index over
 *     the named children of the call's argument list, which is not always the
 *     source-level argument number: an interleaved comment is a named child,
 *     a spread element occupies one index but supplies an unknown number of
 *     arguments (so every later index is unreliable), and a tagged template
 *     maps template positions onto the same index space. The arg <-> param
 *     mapping a linker builds on top of this is therefore best-effort, and is
 *     exactly correct for the overwhelmingly common case of a plain,
 *     comment-free, spread-free argument list.
 *  2. SEEDS AND FLOWS ARE ROOT-SPLIT, NOT DEDUPED ACROSS RULES. A call
 *     argument tainted under two rules yields one seed per rule.
 *
 * Language specifics come exclusively from the per-language executor
 * (`getLanguageSupport`); no grammar node type, language name or file
 * extension is named in this file (enforced by summary.test.ts).
 */

/** A call argument that a RULE SOURCE taints at this call site — the "caller
 * half" of an interprocedural flow, waiting for a callee summary to resolve. */
export interface CallArgSeed {
  ruleId: string;
  calleeName: string;
  argIndex: number;
  /** source ... call argument */
  trace: TraceStep[];
  file: string;
  /** 1-based line of the call site */
  line: number;
  /** FP tuning R6: arguments the call passes (absent: unknown — the executor declares no arity) */
  argCount?: number;
  /** FP tuning: the call's receiver type, when the executor can read it (linker narrowing) */
  recvType?: string;
  /** FP tuning: the call has no receiver (`helper(x)`): a same-file definition shadows any other */
  receiverless?: true;
  /** FP tuning R4a / R5: the seed holds only if some alternative's conditions are all uncut (callcond.ts) */
  alts?: CallCond[][];
}

/** One thing a function does with one of its parameters: reach a sink, or
 * hand it to another call (the "callee half" of an interprocedural flow). */
export interface ParamFlowRec {
  paramIndex: number;
  kind: "to-sink" | "to-call";
  /** param step first */
  steps: TraceStep[];
  /** to-sink: norm(sink node text) — fingerprint input for the linked finding */
  sinkContext?: string;
  sinkLine?: number;
  sinkEndLine?: number;
  enclosingFn?: string;
  /** to-call: the onward call this parameter flows into */
  calleeName?: string;
  argIndex?: number;
  /** to-call (FP tuning R6): arguments the onward call passes, when known */
  argCount?: number;
  /** to-call (FP tuning): the onward call's receiver type, when known */
  recvType?: string;
  /** to-call (FP tuning): the onward call has no receiver */
  receiverless?: true;
  /** FP tuning R4a / R5: the flow holds only if some alternative's conditions are all uncut (callcond.ts) */
  alts?: CallCond[][];
}

/** Everything a caller needs to know about one function, for one rule. */
export interface FnSummary {
  ruleId: string;
  /** binding names for the unique-name index; may be empty (anonymous) */
  names: string[];
  file: string;
  /** byte offset of the unit — identity within `file` */
  startIndex: number;
  flows: ParamFlowRec[];
  /** FP tuning R6: the unit's parameter count, when the executor declares arity (absent: unknown) */
  paramCount?: number;
  /** FP tuning R6: the last parameter is variadic (accepts paramCount - 1 or more arguments) */
  varargs?: boolean;
  /** FP tuning: the simple name of the class declaring the function (linker receiver narrowing) */
  className?: string;
}

/** The plain-data facts one file contributes to the interprocedural pass. */
export interface FileFacts {
  file: string;
  lang: LanguageId;
  seeds: CallArgSeed[];
  summaries: FnSummary[];
  /** raw import specifiers, resolved to files at link time */
  importSpecifiers: string[];
  /** Ids of rules whose `unless-project-contains` matched in this file (project-level veto). */
  projectMarks?: string[];
  /** Plan 12: ids of rules whose `if-project-contains` precondition this file satisfies. */
  projectRequires?: string[];
  /** Plan 13: the file's classes (`LanguageSupport.classTable`), for cross-file guard inheritance. */
  classes?: ClassFact[];
  /** Plan 13: route findings whose class-level guards come from a base in another file;
   * dropped after every file has reported when that base supplies a `requires-guard` match. */
  inheritedGuards?: { ruleId: string; fingerprint: string; base: string }[];
  /** FP tuning C1: findings of a pattern-either entry with its own `if-project-contains`, each
   * kept only when some file lists its `key` in `projectRequires`. */
  entryRequires?: { ruleId: string; fingerprint: string; line: number; key: string }[];
  /** Views this file renders and whether each render's model carries request data (controller -> view linking). */
  viewRenders?: ViewRenderFact[];
  /** FP tuning R4a / R5: the file's per-function call summaries (callsum.ts), for the cross-file conditions. */
  callables?: CallableFact[];
  /** FP tuning R4a / R5: intraprocedural findings whose taint is conditional on calls of other files. */
  conditional?: ConditionalFinding[];
}

/** A finding kept only if some alternative's conditions are all uncut (applyCallConditions). */
export interface ConditionalFinding {
  ruleId: string;
  fingerprint: string;
  /** The finding's start and end lines: two sinks may share a fingerprint, one of them unconditional. */
  line: number;
  endLine?: number;
  alts: CallCond[][];
}

/** One render of a view by a host file, with whether its model is tainted. */
export interface ViewRenderFact {
  render: ViewRender;
  line: number;
  tainted: boolean;
}

/**
 * Whether each render site's model carries request data: the host language's
 * shared sources (extends-sources) and request-bound handler parameters, walked
 * with the ordinary taint propagation over the units holding the sites. One walk
 * per unit, however many sites it holds.
 */
export async function collectViewRenders(
  engine: RuleEngine,
  extraSources: Map<LanguageId, PatternClause[]>,
  ctx: FileScanContext,
  sites: readonly ViewRenderSite[],
  warn: (m: string) => void,
): Promise<ViewRenderFact[]> {
  const { file, lang, index } = ctx;
  const probe: Rule = { id: "view-model", severity: "low", languages: [lang], message: "", taint: { sources: [], sinks: [] } };
  const ct = await compileTaint(engine, probe, lang, extraSources, warn);
  const scan = scanTaint(index, ct);
  const units = ctx.unitPositions.map((p) => index.nodes[p]!);
  /** The OUTERMOST function unit (below the file root) holding `n`: a render inside a local
   * function or lambda sees the taint of the enclosing method's parameters and locals. */
  const root = units[units.length - 1]!;
  const unitOf = (n: TsNode): TsNode => {
    let best = root;
    for (const u of units)
      if (u !== root && u.startIndex <= n.startIndex && u.endIndex >= n.endIndex && (best === root || u.endIndex - u.startIndex > best.endIndex - best.startIndex)) best = u;
    return best;
  };
  const support = getLanguageSupport(lang);
  const identTypes = new Set(support?.identifierNodeTypes ?? []);
  /** The first identifier leaf of an expression (`vm` of `vm.Name`, of `vm`, of `vm.Items[0]`). */
  const rootName = (n: TsNode): string | null => {
    for (let cur: TsNode | undefined = n; cur; cur = cur.namedChildren[0]) if (cur.namedChildCount === 0) return identTypes.has(cur.type) ? cur.text : null;
    return null;
  };
  const argsOf = (call: TsNode): TsNode[] => {
    for (const cs of support?.callSpecs ?? []) if (cs.types.includes(call.type)) return selectPath(call, cs.argsField)?.namedChildren ?? [];
    return [];
  };
  const walks = new Map<number, { calls: Set<string>; assigned: boolean; members: Set<string> }>();
  const walk = (unit: TsNode, handler: boolean) => {
    const key = unit.id * 2 + (handler ? 1 : 0);
    let w = walks.get(key);
    if (w) return w;
    const res = { calls: new Set<string>(), assigned: false, members: new Set<string>() };
    const roots = annotationRoots(ct, unit, ctx);
    if (handler)
      for (const p of boundHandlerParams(unit, lang))
        for (const name of p.names)
          if (!roots.has(name)) roots.set(name, { steps: [traceStep(file, p.node, "source")], paramIndex: null });
    propagateUnit(unit, roots, ct, file, lang, {
      onTaintedCallArg(_name, argIndex, _incoming, node) { res.calls.add(`${node.id}:${argIndex}`); },
      onTaintedAssignment(lhs, declares) {
        if (!declares) res.assigned = true;
        // A tainted value stored INTO an object (`vm.Name = q`) taints the object for its render.
        if (lhs.namedChildCount > 0) { const name = rootName(lhs); if (name) res.members.add(name); }
      },
    }, scan);
    walks.set(key, res);
    return res;
  };
  return sites.map((s) => {
    let tainted = s.bound === true;
    if (!tainted && s.call) {
      const w = walk(unitOf(s.call), false);
      const args = argsOf(s.call);
      tainted = (s.argIndexes ?? []).some((i) => {
        if (w.calls.has(`${s.call!.id}:${i}`)) return true;
        const name = args[i] ? rootName(args[i]!) : null;
        return name !== null && w.members.has(name);
      });
    }
    if (!tainted) tainted = (s.handlers ?? []).some((h) => walk(h, true).assigned);
    return { render: s.render, line: s.line, tainted };
  });
}

/** Whether some language's shared sources mark the view model (`view-model: true`): render facts are wanted. */
export function wantsViewModels(extraSources: Map<LanguageId, PatternClause[]>): boolean {
  for (const clauses of extraSources.values()) if (clauses.some((c) => c["view-model"] === true)) return true;
  return false;
}

/** The no-facts result: no executor, no applicable taint rule, or a file the
 * parser could not handle. Exported so consumers never hand-roll the shape. */
export function emptyFacts(file: string, lang: LanguageId): FileFacts {
  return { file, lang, seeds: [], summaries: [], importSpecifiers: [] };
}

/**
 * Strips one matching pair of surrounding delimiters from a literal's source
 * text. Language-neutral by construction: a delimiter is the first character
 * when it equals the last one and is not itself part of a word, so it covers
 * every quoting style the supported grammars use without naming any of them.
 */
function stripQuotes(text: string): string {
  const first = text[0];
  if (text.length >= 2 && first !== undefined && first === text[text.length - 1] && !/[\w$]/.test(first))
    return text.slice(1, -1);
  return text;
}

/**
 * Raw module specifiers this file imports: the executor's `importSpecs`
 * (text of the `specifierField` child) plus dynamic-require calls whose callee
 * text is one of `requireCalleeNames` and whose first argument is a literal
 * (per `literalNodeTypes` — in real grammars a string literal is NOT a leaf, it
 * has a fragment child, so literal-ness rather than leaf-ness is the test).
 * Deduplicated, quote-stripped, source order.
 */
function collectImportSpecifiers(index: NodeIndex, lang: LanguageId): string[] {
  const support = getLanguageSupport(lang);
  if (!support) return [];
  const literalTypes = new Set(support.literalNodeTypes);
  const requireNames = new Set(support.requireCalleeNames);
  const out = new Set<string>();
  for (let i = 0; i < index.type.length; i++) {
    const nodeType = index.type[i]!;
    const n = index.nodes[i]!;
    for (const spec of support.importSpecs) {
      if (!spec.types.includes(nodeType)) continue;
      const s = n.childForFieldName(spec.specifierField);
      if (s) out.add(stripQuotes(s.text));
    }
    if (requireNames.size === 0) continue;
    for (const cs of support.callSpecs) {
      if (!cs.types.includes(nodeType)) continue;
      const callee = selectPath(n, cs.calleeField);
      const args = selectPath(n, cs.argsField);
      if (!callee || !args || !requireNames.has(callee.text)) continue;
      const first = args.namedChildren[0];
      if (first && literalTypes.has(first.type)) out.add(stripQuotes(first.text));
    }
  }
  return [...out];
}

/** A tainted call argument observed during a propagation walk, before it is
 * turned into plain data (holds a node, never escapes this module). */
interface CallObs {
  calleeName: string;
  argIndex: number;
  incoming: Rooted;
  node: TsNode;
  /** FP tuning R6: the call's argument count, when the executor declares arity */
  argCount?: number;
}

/** The trace hop for "this taint reached argument N of a call". */
function argStep(file: string, obs: CallObs): TraceStep {
  return traceStep(file, obs.node, `argument ${obs.argIndex} of ${obs.calleeName}`);
}

/**
 * Which (call node, argument) pairs a set of REPORTED sink hits already covers,
 * keyed by the call node's `startIndex`. A `null` value means "every argument
 * of that call" — the sink matched the call as a whole without capturing a
 * `$DATA` argument, so the report speaks for whichever argument carried the
 * taint.
 *
 * A hit that is not call-shaped (per the executor's `callSpecs`), or whose
 * `$DATA` lies outside the argument list, contributes nothing: it is not an
 * argument-level report and must not suppress one.
 */
function coveredArgs(hits: SinkHit[], lang: LanguageId): Map<number, Set<number> | null> {
  const support = getLanguageSupport(lang);
  const covered = new Map<number, Set<number> | null>();
  if (!support) return covered;
  for (const hit of hits) {
    const cs = support.callSpecs.find((c) => c.types.includes(hit.node.type));
    if (!cs) continue;
    const args = selectPath(hit.node, cs.argsField);
    if (!args) continue;
    const key = hit.node.startIndex;
    if (covered.get(key) === null) continue; // already "all arguments"
    const data = hit.captures.get(DATA_METAVAR);
    if (!data) {
      covered.set(key, null);
      continue;
    }
    const i = args.namedChildren.findIndex(
      (c) => c.startIndex <= data.startIndex && data.endIndex <= c.endIndex,
    );
    if (i < 0) continue; // the reported expression is not one of the arguments
    const set = covered.get(key) ?? new Set<number>();
    set.add(i);
    covered.set(key, set);
  }
  return covered;
}

/** True when `covered` already reports this exact (call node, argument). */
function isCovered(covered: Map<number, Set<number> | null>, obs: CallObs): boolean {
  const set = covered.get(obs.node.startIndex);
  if (set === undefined) return false; // no reported sink at this call at all
  return set === null || set.has(obs.argIndex); // null => the whole call is reported
}

/**
 * Collects this file's interprocedural facts for every taint rule applicable
 * to `lang`. Never throws; a rule whose clauses do not compile is skipped
 * (warned once by `compileTaint`), and no executor / no applicable taint rule
 * yields {@link emptyFacts}.
 *
 * Per rule, each function unit is walked twice by {@link propagateUnit}:
 *   - SEED pass, roots = the rule's `param-annotation` seeds only
 *     ({@link annotationRoots}, empty for every rule without such a clause):
 *     records every call argument tainted by a rule SOURCE
 *     (`incoming.paramIndex === null`, which those seeds deliberately are).
 *     Param-rooted taint is skipped here — it belongs to the unit's summary,
 *     not to a caller-side seed.
 *   - SUMMARY pass, roots = {@link paramBindings}: records what each PARAMETER
 *     reaches (`incoming.paramIndex !== null`), either a sink (filtered by
 *     `passesRuleFilters`, exactly as the intraprocedural runner does) or an
 *     onward call.
 * The seed pass's sink hits ARE the intraprocedural findings (identical
 * inputs — no roots, the same rule, the same unit), so {@link collectRuleFacts}
 * emits both from that one walk and `RuleEngine.analyzeFile` no longer runs
 * `runTaintRule` separately; see {@link collectRuleFacts}.
 *
 * SINK-CALL SUPPRESSION INVARIANT: `onTaintedCallArg` also fires for a call
 * that is ITSELF a sink match of the same rule (`exec(tainted)` reports callee
 * "exec"). A seed or `to-call` edge is dropped **only when the SAME (call node,
 * argument index) is actually REPORTED for this rule** — as an intraprocedural
 * finding in the seed pass, or as a `to-sink` flow in the summary pass. Three
 * things follow, and each is pinned by test:
 *   - a hit VETOED by `passesRuleFilters` reports nothing, so the seed / edge
 *     survives (otherwise the flow would vanish from every pass at once);
 *   - only the argument the sink's `$DATA` covers is suppressed, so
 *     `foo(tainted, alsoTainted)` under a sink on argument 0 still seeds
 *     argument 1 (a sink that captures no `$DATA` speaks for the whole call,
 *     and does suppress every argument of it);
 *   - in the summary pass the set is built from the PARAMETER-rooted reported
 *     hits only — the flows that pass actually emits — so a source-rooted sink
 *     on a call cannot silence a parameter's edge into another argument of it.
 * A sink matching some INNER node of a call (an argument object literal, say)
 * is not call-shaped at the call's own `startIndex` and suppresses nothing.
 */
export async function collectFileFacts(
  engine: RuleEngine,
  rules: Rule[],
  extraSources: Map<LanguageId, PatternClause[]>,
  file: string,
  lang: LanguageId,
  root: TsNode,
  warn: (m: string) => void,
): Promise<FileFacts> {
  const taintRules = rules.filter((r) => r.taint && r.languages.includes(lang));
  if (!getLanguageSupport(lang) || taintRules.length === 0) return emptyFacts(file, lang);

  const ctx = prepareFileScan(file, lang, root);
  const facts = emptyFacts(file, lang);
  facts.importSpecifiers = ctx.importSpecifiers;
  const classes = getLanguageSupport(lang)?.receiverTypes ? getLanguageSupport(lang)?.classTable?.(root) : undefined;
  if (classes) facts.classes = classes;
  const callables = fileCallables(engine, ctx);
  if (callables) facts.callables = callables;
  for (const rule of taintRules) {
    const out = await collectRuleFacts(engine, rule, extraSources, ctx, false, warn);
    facts.seeds.push(...out.seeds);
    facts.summaries.push(...out.summaries);
    if (out.conditional.length > 0) (facts.conditional ??= []).push(...out.conditional);
  }
  return facts;
}

/** FP tuning R4a / R5: the file's call summaries as plain data, or undefined (no executor support). */
export function fileCallables(engine: RuleEngine, ctx: FileScanContext): CallableFact[] | undefined {
  const info = fileCallInfo(ctx.index, ctx.lang, summaryOptions(engine, ctx.lang));
  return info ? info.callables.map((c) => ({ ...c, file: ctx.file })) : undefined;
}

/**
 * The per-file work every taint rule of that file shares: ONE descent into the
 * CST ({@link buildNodeIndex}), one function-unit list, one import scan. Holds
 * CST nodes, so it must not outlive the tree its caller deletes.
 */
export interface FileScanContext {
  file: string;
  lang: LanguageId;
  index: NodeIndex;
  /** function-unit index POSITIONS, document order, file root last */
  unitPositions: number[];
  importSpecifiers: string[];
}

/** Builds the {@link FileScanContext} for one parsed file. `index`, when the
 * caller already flattened `root` (the pattern-rule path does), is reused. */
export function prepareFileScan(
  file: string, lang: LanguageId, root: TsNode, index: NodeIndex = buildNodeIndex(root),
): FileScanContext {
  return {
    file, lang, index,
    unitPositions: functionUnitPositions(index, lang),
    importSpecifiers: collectImportSpecifiers(index, lang),
  };
}

/**
 * The SOURCE-rooted seeds a rule's `param-annotation` clauses contribute to one
 * function unit (spec §3, W3a): every name bound by a parameter carrying one of
 * the named annotations, rooted at that parameter with `paramIndex: null`.
 *
 * Empty — and free, no CST descent at all — for a rule with no such clause, and
 * for a language whose executor declares no parameter-annotation support
 * ({@link annotatedParams} returns nothing there; the load-time lint already
 * told the rule author, so this stays silent rather than warning per file).
 *
 * The trace hop is an ordinary `source` step anchored at the PARAMETER, so a
 * reader sees the annotation itself as the origin and every downstream consumer
 * (trace rendering, the linker's splice) treats it exactly as a pattern source.
 * First parameter wins a repeated name, matching `paramBindings`'s rule.
 */
function annotationRoots(ct: CompiledTaint, unit: TsNode, ctx: FileScanContext): Map<string, Rooted> {
  const roots = new Map<string, Rooted>();
  /** FP tuning: a parameter of a type that may be a project enum is a source only if it is not one. */
  const root = (param: TsNode): Rooted => {
    const type = ct.scalarTaint ? null : possibleEnumParamType(param, ctx.lang);
    return {
      steps: [traceStep(ctx.file, param, "source")], paramIndex: null,
      ...(type ? { alts: [[{ kind: "enum" as const, file: ctx.file, ref: { name: type, argIndex: 0 } }]] } : {}),
    };
  };
  // Plan 12: a route handler's request-bound parameters are sources.
  if (ct.routeParams) {
    // Outside the route model only binding-annotated parameters count (convention-routed MVC).
    for (const p of boundHandlerParams(unit, ctx.lang, !handlerStarts(ctx).has(unit.startIndex)))
      for (const name of p.names)
        if (!roots.has(name)) roots.set(name, root(p.node));
  }
  if (ct.paramAnnotations.size === 0) return roots;
  for (const p of annotatedParams(unit, ctx.lang)) {
    if (!p.annotations.some((a) => ct.paramAnnotations.has(a))) continue;
    // FP tuning R1: a typed scalar (`@PathVariable UUID id`, `@RequestParam List<Short> ys`)
    // carries no injection payload — the same types the route model already excludes.
    if (!ct.scalarTaint && isScalarTypedParam(p.node, ctx.lang)) continue;
    for (const name of p.names)
      if (!roots.has(name)) roots.set(name, root(p.node));
  }
  return roots;
}

const arityMemo = new WeakMap<FileScanContext, Map<number, UnitArity | null>>();
/** A unit's arity (FP tuning R6), once per file: every taint rule summarizes the same units. */
function arityOf(ctx: FileScanContext, unit: TsNode): UnitArity | null {
  let m = arityMemo.get(ctx);
  if (!m) arityMemo.set(ctx, (m = new Map()));
  let a = m.get(unit.id);
  if (a === undefined) m.set(unit.id, (a = unitArity(unit, ctx.lang)));
  return a;
}

/** `{ recvType }` for a call whose receiver type is known, else nothing. */
function withRecv(ctx: FileScanContext, call: TsNode): { recvType?: string; receiverless?: true } {
  const t = recvTypeOf(ctx, call);
  if (t !== undefined) return { recvType: t };
  const rt = getLanguageSupport(ctx.lang)?.receiverTypes;
  return rt !== undefined && rt.callTypes.includes(call.type) && call.childForFieldName(rt.receiverField) === null ? { receiverless: true } : {};
}

const recvMemo = new WeakMap<FileScanContext, Map<number, string | null>>();
/** A call's receiver type (FP tuning: linker narrowing), once per file and call: every taint rule asks. */
function recvTypeOf(ctx: FileScanContext, call: TsNode): string | undefined {
  let m = recvMemo.get(ctx);
  if (!m) recvMemo.set(ctx, (m = new Map()));
  let t = m.get(call.id);
  if (t === undefined) {
    // A receiverless call (`helper(x)`) may be a static import or an outer class's method:
    // its receiver type is no evidence, so it is never narrowed.
    const rt = getLanguageSupport(ctx.lang)?.receiverTypes;
    const receiverless = rt !== undefined && rt.callTypes.includes(call.type) && call.childForFieldName(rt.receiverField) === null;
    m.set(call.id, (t = receiverless ? null : callReceiverType(call, ctx.lang)));
  }
  return t ?? undefined;
}

const classMemo = new WeakMap<FileScanContext, Map<number, string | null>>();
/** The class declaring a unit, once per file. */
function classOf(ctx: FileScanContext, unit: TsNode): string | undefined {
  const spec = getLanguageSupport(ctx.lang)?.receiverTypes;
  if (!spec) return undefined;
  let m = classMemo.get(ctx);
  if (!m) classMemo.set(ctx, (m = new Map()));
  let c = m.get(unit.id);
  if (c === undefined) m.set(unit.id, (c = spec.enclosingClass(unit)));
  return c ?? undefined;
}

const handlerStartMemo = new WeakMap<FileScanContext, Set<number>>();
/** Start offsets of this file's route handler units (the Plan 9 route model), computed once per file. */
function handlerStarts(ctx: FileScanContext): Set<number> {
  let set = handlerStartMemo.get(ctx);
  if (!set) {
    const root = ctx.index.nodes[ctx.unitPositions[ctx.unitPositions.length - 1]!]!;
    set = new Set(routeFacts(root, ctx.lang).flatMap((r) => (r.handler ? [r.handler.startIndex] : [])));
    handlerStartMemo.set(ctx, set);
  }
  return set;
}

/** What one taint rule contributes to one file: its intraprocedural findings
 * (when asked for) and its half of the interprocedural facts. */
export interface RuleFacts {
  findings: Finding[];
  seeds: CallArgSeed[];
  summaries: FnSummary[];
  /** Findings (of `findings`) whose taint is conditional on calls of other files. */
  conditional: ConditionalFinding[];
}

/**
 * One taint rule against one file: the merged driver behind both
 * {@link collectFileFacts} and `RuleEngine.analyzeFile`.
 *
 * TWO WALKS PER (RULE, UNIT), NOT THREE. The intraprocedural sink pass and the
 * seed pass take IDENTICAL inputs — the same unit, the same compiled clauses,
 * the same (annotation-only) roots — and differ only in that the seed pass
 * attaches an observer hook,
 * which cannot change which sinks are hit. So this runs that walk once and
 * reads both out of it:
 *   - FINDINGS: the hits, de-duplicated across units by sink `startIndex`
 *     (units nest, so the same sink is visited by several of them — the claim
 *     is taken BEFORE the filter verdict, exactly as the standalone
 *     {@link runTaintRule} takes it, so a filtered-out sink still consumes its
 *     node) and then gated on `passesRuleFilters`;
 *   - SEEDS: the hook's source-rooted call arguments, minus the ones the
 *     REPORTED hits of this same unit already cover (the suppression invariant
 *     documented on {@link collectFileFacts} — the verdicts computed for the
 *     findings are the very same verdicts that decide coverage here, so the
 *     two can never disagree).
 * The summary (parameter-rooted) pass that follows is unchanged.
 *
 * `emitFindings` is false when the caller only wants facts — a rule carrying
 * BOTH a `pattern` and a `taint` block reports through its pattern, so its
 * taint findings would be discarded; the filter verdicts are still computed,
 * because seed coverage depends on them.
 */
export async function collectRuleFacts(
  engine: RuleEngine,
  rule: Rule,
  extraSources: Map<LanguageId, PatternClause[]>,
  ctx: FileScanContext,
  emitFindings: boolean,
  warn: (m: string) => void,
  wantFacts = true,
): Promise<RuleFacts> {
  const { file, lang, index } = ctx;
  const out: RuleFacts = { findings: [], seeds: [], summaries: [], conditional: [] };
  const ct = await compileTaint(engine, rule, lang, extraSources, warn);
  // A rule whose sources are ALL `param-annotation` clauses has no compiled
  // source pattern and is still a complete rule.
  if ((ct.sources.length === 0 && ct.paramAnnotations.size === 0 && !ct.routeParams && ct.outArgSources.length === 0) || ct.sinks.length === 0) return out;
  // Findings only (no facts for other files): without a sink in this file the rule can report nothing here.
  if (!wantFacts && !hasSinkMatch(index, ct)) return out;
  const scan = scanTaint(index, ct);

  // Units nest (and the file root is itself a unit), so the same call site is
  // visited by several walks: one seed per (call node, argument) per rule.
  const seededCalls = new Set<string>();
  // startIndex of sink nodes already turned into a finding candidate, for the
  // same reason.
  const claimedSinks = new Set<number>();

  // `propagateUnit` returns every sink match; the rule's own constraint
  // operators are applied afterwards (they are async). A rule carrying none
  // of them cannot veto anything, so skip the per-hit await entirely.
  const filtersHits =
    rule["pattern-not"] !== undefined ||
    (rule.constraints?.length ?? 0) > 0 ||
    rule["in-function"] !== undefined ||
    hasContextOps(rule) ||
    ct.sinks.some((s) => s.ops !== undefined);
  /** Per-hit "the rule actually reports this" verdicts, in `hits` order: the
   * rule's filters, then the matching sink clause's own context operators. */
  const verdicts = async (hits: SinkHit[]): Promise<boolean[]> => {
    if (!filtersHits) return hits.map(() => true);
    const out: boolean[] = [];
    for (const h of hits) {
      out.push(
        (await passesRuleFilters(engine, rule, lang, h.node, h.captures, warn)) &&
        (h.ops === undefined || (await contextHolds(engine, h.ops, rule, lang, h.node, h.captures, warn))),
      );
    }
    return out;
  };
  // The constraints alone are synchronous: checked inside the walk, before a
  // sink's data is taint-checked (see PropagationHooks.sinkAccept).
  const sinkAccept = rule.constraints?.length
    ? (c: Map<string, TsNode>) => constraintsHold(engine, rule, lang, c, warn)
    : undefined;

  for (const pos of ctx.unitPositions) {
    const unit = index.nodes[pos]!;
    // --- sink + seed pass: every hit is rule-source rooted -------------------
    // The roots are empty EXCEPT for W3a parameter-annotation seeds, which are
    // source-rooted (`paramIndex: null`) precisely so they behave as a rule
    // source does in this pass: they produce intraprocedural findings, and the
    // hook below records their onward call arguments as CallArgSeeds for the
    // linker. An annotated controller parameter IS the origin of the taint —
    // there is no caller to wait for — so the parameter-ROOTED representation
    // (which the summary pass below still builds, from `paramBindings`) would
    // strand the flow: its `to-sink` records only ever resolve for a caller
    // that passes something tainted in.
    const sourceCalls: CallObs[] = [];
    const hits = propagateUnit(unit, annotationRoots(ct, unit, ctx), ct, file, lang, {
      sinkAccept,
      onTaintedCallArg(calleeName, argIndex, incoming, node, argCount) {
        if (incoming.paramIndex === null) sourceCalls.push({ calleeName, argIndex, incoming, node, argCount });
      },
    }, scan);
    const passed = await verdicts(hits);

    if (emitFindings) {
      for (let i = 0; i < hits.length; i++) {
        const hit = hits[i]!;
        if (claimedSinks.has(hit.node.startIndex)) continue;
        // A hit its own sink clause's context vetoes claims nothing: another
        // clause of the rule may still report this node.
        if (!passed[i] && hit.ops !== undefined) continue;
        claimedSinks.add(hit.node.startIndex);
        if (!passed[i]) continue;
        // `extra` adds ONLY the trace — never overrides ruleId/severity/fingerprint.
        const f = engine.makeFinding(rule, file, lang, hit.node, {
          trace: [...hit.incoming.steps, traceStep(file, hit.node, "sink")],
        });
        out.findings.push(f);
        if (hit.incoming.alts) out.conditional.push({ ruleId: rule.id, fingerprint: f.fingerprint, line: f.startLine, endLine: f.endLine, alts: hit.incoming.alts });
      }
    }

    // Only a sink the rule actually REPORTS covers a flow; a hit vetoed by
    // passesRuleFilters produces no finding, so its seed must survive.
    const seedCovered = coveredArgs(hits.filter((_, i) => passed[i]!), lang);
    for (const obs of sourceCalls) {
      if (isCovered(seedCovered, obs)) continue; // this argument IS the reported sink
      const key = `${obs.node.startIndex}\u0000${obs.argIndex}`;
      if (seededCalls.has(key)) continue;
      seededCalls.add(key);
      out.seeds.push({
        ruleId: rule.id,
        calleeName: obs.calleeName,
        argIndex: obs.argIndex,
        trace: [...obs.incoming.steps, argStep(file, obs)],
        file,
        line: line(obs.node),
        ...(obs.argCount !== undefined ? { argCount: obs.argCount } : {}),
        ...withRecv(ctx, obs.node),
        ...(obs.incoming.alts ? { alts: obs.incoming.alts } : {}),
      });
    }

    // --- summary pass: parameter-rooted taint ------------------------------
    const names = unitNames(unit, lang);
    const binds = paramBindings(unit, lang);
    const roots = new Map<string, Rooted>();
    // FP tuning: a parameter declared with a type the project may declare as an enum holds
    // a constant whatever a caller passes (`writeCreate(LookupRegister register, ...)`).
    const paramNodes = binds.length > 0 && !ct.scalarTaint ? selectPath(unit, getLanguageSupport(lang)!.paramsField)?.namedChildren : undefined;
    for (const b of binds) {
      if (roots.has(b.name)) continue; // first parameter wins a repeated name
      const p = paramNodes?.[b.paramIndex];
      const type = p ? possibleEnumParamType(p, lang) : null;
      roots.set(b.name, {
        steps: [{ file, line: line(unit), snippet: b.name, note: `param ${b.name}` }],
        paramIndex: b.paramIndex,
        ...(type ? { alts: [[{ kind: "enum" as const, file, ref: { name: type, argIndex: 0 } }]] } : {}),
      });
    }

    const paramCalls: CallObs[] = [];
    // G7: further parameter roots of a tainted argument (PropagationHooks.allParamRoots).
    const extraCalls: CallObs[] = [];
    const paramHits =
      roots.size === 0
        ? []
        : propagateUnit(unit, roots, ct, file, lang, {
            sinkAccept,
            allParamRoots: true,
            onTaintedCallArg(calleeName, argIndex, incoming, node, argCount, extra) {
              if (incoming.paramIndex !== null) (extra ? extraCalls : paramCalls).push({ calleeName, argIndex, incoming, node, argCount });
            },
          }, scan);

    // Exactly the hits this pass emits as `to-sink`: reported by the rule AND
    // parameter-rooted. A source-rooted hit belongs to the intraprocedural
    // pass and says nothing about a parameter's onward flow.
    const paramPassed = await verdicts(paramHits);
    const emitted = paramHits.filter((h, i) => paramPassed[i]! && h.incoming.paramIndex !== null);

    const flows: ParamFlowRec[] = [];
    const sinkFlow = (hit: SinkHit, incoming: Rooted): ParamFlowRec => ({
      paramIndex: incoming.paramIndex!,
      kind: "to-sink",
      steps: [...incoming.steps, traceStep(file, hit.node, "sink")],
      sinkContext: norm(hit.node.text),
      sinkLine: line(hit.node),
      sinkEndLine: hit.node.endPosition.row + 1,
      enclosingFn: enclosingFunctionName(hit.node, lang),
      ...(incoming.alts ? { alts: incoming.alts } : {}),
    });
    for (const hit of emitted) flows.push(sinkFlow(hit, hit.incoming));
    const flowCovered = coveredArgs(emitted, lang);
    const callFlow = (obs: CallObs): ParamFlowRec => ({
      paramIndex: obs.incoming.paramIndex!,
      kind: "to-call",
      steps: [...obs.incoming.steps, argStep(file, obs)],
      calleeName: obs.calleeName,
      argIndex: obs.argIndex,
      ...(obs.argCount !== undefined ? { argCount: obs.argCount } : {}),
      ...withRecv(ctx, obs.node),
      ...(obs.incoming.alts ? { alts: obs.incoming.alts } : {}),
    });
    for (const obs of paramCalls) {
      if (isCovered(flowCovered, obs)) continue; // this argument is already a to-sink flow
      flows.push(callFlow(obs));
    }
    // G7: every FURTHER parameter root of a sink / call argument is a flow of
    // its own, so a caller tainting any of them links. Appended after all the
    // primary flows: for a parameter that already had flows, the linker meets
    // them first, so its findings (first arrival per fingerprint) and traces
    // are unchanged; a sink tainted through two arguments of one call is one
    // finding (one fingerprint), traced via the lowest argument's seed.
    for (const hit of emitted) for (const r of hit.alsoRooted ?? []) flows.push(sinkFlow(hit, r));
    for (const obs of extraCalls) {
      if (isCovered(flowCovered, obs)) continue;
      flows.push(callFlow(obs));
    }

    // A named unit is summarized even with no flows, so the linker's
    // unique-name index can still SEE the ambiguity of a name two functions
    // share. An anonymous unit with nothing to say is pure noise and dropped.
    if (flows.length > 0 || names.length > 0) {
      const arity = arityOf(ctx, unit);
      const className = classOf(ctx, unit);
      out.summaries.push({
        ruleId: rule.id, names, file, startIndex: unit.startIndex, flows,
        ...(arity ? { paramCount: arity.paramCount, ...(arity.varargs ? { varargs: true } : {}) } : {}),
        ...(className !== undefined ? { className } : {}),
      });
    }
  }
  return out;
}
