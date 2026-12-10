import type { LanguageId } from "@scanx-sec/parser";
import { DEFAULT_SUMMARY_ROUNDS } from "@scanx-sec/core";
import {
  bindingLeafNames, callReceiverType, nestedScopeOf, paramBindings, selectPath, unitArity, unitNames, walk,
  type NodeIndex, type TsNode, type UnitArity,
} from "./ast.js";
import { getLanguageSupport } from "./languages/index.js";
import type { CallSpec, CallSummarySpec, LanguageSupport } from "./languages/types.js";

/**
 * Per-function CALL SUMMARIES (FP tuning R4a / R4 / R5 / G1): rule-independent,
 * plain-data facts about what each named function of a file does with its
 * parameters, and the per-call-site verdicts the taint walk reads from them.
 *
 *   - RETURN DEPENDENCE: which parameters can reach a returned value. A call to a
 *     summarized function whose returned value does not depend on an argument is
 *     clean through that argument (`where(f, args)` appends only literals and
 *     pushes `f`'s values into `args`). Tracked over the function's names, like
 *     the taint walk, plus MUTATION: a method call on a local (`sb.append(p)`,
 *     `list.add(p)`) or a field write (`c.role = p`) makes the receiver depend on
 *     the arguments, so a builder that appends a parameter still returns it. An
 *     unknown callee keeps "its result carries its arguments".
 *   - GUARDS: a function that checks a parameter against a constant allow-list
 *     (`if (!ALLOWED.contains(p)) throw`), parses it into a closed set
 *     (`Kind.valueOf(p)`), or passes it to an egress (private-address) check and
 *     throws — directly, or by delegating the parameter to such a function.
 *   - Calls resolve LOCALLY (this file) only when the receiver is this class (or
 *     the call has none) and the class declares a candidate of matching name and
 *     arity; every other call is OPEN — the cross-file pass resolves it later from
 *     the {@link CallableFact}s (see callcond.ts).
 *
 * Local summaries are a small fixed point (callees may follow callers, and recurse):
 * return dependence starts from "every parameter" and only shrinks; guards start from
 * none and only grow — every round is sound, so the round cap only costs precision.
 *
 * Language specifics come exclusively from the executor (`callSummaries`,
 * `receiverTypes`, `callSpecs`, `nonValuePositions`); no grammar node type is
 * named here (enforced by summary.test.ts).
 */

/**
 * The kinds of guard a function can be summarized as; a rule names the kinds that clear it:
 * `allowlist` (a constant collection, a parse into a closed set), `pattern` (a closed,
 * identifier-only regular expression), `egress` (a private-address check of an outbound target).
 */
export type GuardKind = "allowlist" | "pattern" | "egress";
export const GUARD_KINDS: readonly GuardKind[] = Object.freeze(["allowlist", "pattern", "egress"]);

/** A call, as the cross-file pass needs it to find the callee. */
export interface CallRef {
  name: string;
  argIndex: number;
  argCount?: number;
  recvType?: string;
  /**
   * A stored-data lookup (`repo.findByCode(c)`) for a `lookups: clean` rule: the call is
   * cut unless it resolves to a project method whose result carries the argument.
   */
  lookupCall?: true;
}

/** A condition on a taint path: a call (RETURN) or a guard (GUARD) only another file can decide. */
export interface CallCond {
  /** ret: a call's result; guard: a guard call; enum: the source's declared type (`ref.name`) is a project enum. */
  kind: "ret" | "guard" | "enum";
  /** The file making the call (the resolution scope). */
  file: string;
  ref: CallRef;
  /** ret: the rule treats lookups as clean (use `retLookup`). */
  lookup?: true;
  /** guard: the guard kinds the rule accepts; ret: the same, for a callee that returns only what it checked. */
  kinds?: GuardKind[];
}

/** Everything the cross-file pass needs about one named function. Plain data. */
export interface CallableFact {
  names: string[];
  /** Set by the fact collector (summary.ts); the per-index summaries do not know the file's name. */
  file?: string;
  startIndex: number;
  className?: string;
  paramCount?: number;
  varargs?: boolean;
  /** Bitmask of parameters reaching a returned value; absent: unknown (no body). */
  ret?: number;
  /** The same with lookup calls' arguments not reaching their result (`taint.lookups: clean`). */
  retLookup?: number;
  /**
   * Parameters reaching a returned value ONLY through a call of another file:
   * `param` reaches it unless the call `via` (made from this file) drops that
   * argument (decided by the cross-file pass, callcond.ts). A parameter is clean
   * when its `ret` bit is clear and every one of its entries here is cut.
   */
  retVia?: { param: number; via: CallRef }[];
  /**
   * Parameters that reach a returned value THROUGH A CHECK: some return hands back a value
   * the function just checked against a constant allow-list or a closed pattern
   * (`if (ALLOWED.contains(p)) return p;`). Such a call's result is clean for a rule
   * that accepts every one of `kinds`; for any other rule the parameter reaches it.
   */
  retGuards?: { param: number; kinds: GuardKind[] }[];
  /** Guarded parameters and the kinds of guard; with `enumType`, only if every project type of that name is an enum. */
  guards?: { param: number; kinds: GuardKind[]; enumType?: string }[];
  /**
   * Parameter `param` is guarded when the call `via` (made from this file) guards its
   * `argIndex` — with one of `kinds` only, when given (a value derived from the parameter).
   */
  guardVia?: { param: number; via: CallRef; kinds?: GuardKind[] }[];
}

/** A conditional dependence: `bits` reach a value unless the cross-file call `via` drops them. */
interface CondDep { bits: number; via: CallRef }
/** Conditional dependences kept per value; the overflow becomes unconditional (sound). */
const MAX_COND_DEPS = 8;
function capConds(conds: CondDep[], overflow: (bits: number) => void): CondDep[] {
  const out: CondDep[] = [];
  const seen = new Set<string>();
  for (const c of conds) {
    const key = `${c.bits}:${c.via.name}:${c.via.argIndex}:${c.via.argCount ?? ""}:${c.via.recvType ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (out.length < MAX_COND_DEPS) out.push(c);
    else overflow(c.bits);
  }
  return out;
}

/** Parameters past this index are not tracked: their arguments are never clean. */
const MAX_PARAMS = 30;
const bit = (i: number): number => (i >= 0 && i < MAX_PARAMS ? 1 << i : 0);
const ALL = (1 << MAX_PARAMS) - 1;
/** Delegated-guard edges kept per parameter. */
const MAX_VIA = 8;

/** Whether `arity` can take `argCount` arguments (unknown either way: yes). */
export function arityTakes(paramCount: number | undefined, varargs: boolean | undefined, argCount: number | undefined): boolean {
  if (paramCount === undefined || argCount === undefined) return true;
  return varargs === true ? argCount >= paramCount - 1 : argCount === paramCount;
}

// ---------------------------------------------------------------------------
// Non-value positions (FP tuning R3 / R4c), shared with the taint walk.
// ---------------------------------------------------------------------------

/**
 * Which children of a node are in a non-value position — `null` none, `"all"` every
 * one (a comparison), a position (that one child: a ternary's condition) or
 * `{ except }` (all but the callee: a boolean / size call; with `receiver` set, not the
 * receiver either — a name-heuristic call with arguments).
 */
export type NonValueVerdict = null | "all" | number | { except: number; receiver?: number };
export interface NonValueFacts { parent: Int32Array; verdict(p: number): NonValueVerdict }
const nonValueMemo = new WeakMap<NodeIndex, NonValueFacts>();

/** Every position's parent position (once per index). */
const parentMemo = new WeakMap<NodeIndex, Int32Array>();
export function parentPositions(ix: NodeIndex): Int32Array {
  const known = parentMemo.get(ix);
  if (known) return known;
  const count = ix.nodes.length;
  const parent = new Int32Array(count).fill(-1);
  const stack: number[] = [];
  for (let q = 0; q < count; q++) {
    while (stack.length > 0 && stack[stack.length - 1]! + ix.size[stack[stack.length - 1]!]! <= q) stack.pop();
    if (stack.length > 0) parent[q] = stack[stack.length - 1]!;
    stack.push(q);
  }
  parentMemo.set(ix, parent);
  return parent;
}

/** Per index: the parent array, and a lazily memoized per-position {@link NonValueVerdict}. */
export function nonValueFacts(
  ix: NodeIndex,
  nvp: NonNullable<LanguageSupport["nonValuePositions"]>,
  callSpecs: readonly CallSpec[],
  calleeName: (callee: TsNode) => string | null,
): NonValueFacts {
  const known = nonValueMemo.get(ix);
  if (known) return known;
  const parent = parentPositions(ix);
  const memo = new Map<number, NonValueVerdict>();
  const compute = (p: number): NonValueVerdict => {
    const t = ix.type[p]!;
    const node = ix.nodes[p]!;
    for (const f of nvp.fields ?? []) {
      if (!f.types.includes(t)) continue;
      const c = node.childForFieldName(f.field);
      const cp = c ? ix.pos.get(c.id) : undefined;
      if (cp !== undefined) return cp;
    }
    for (const o of nvp.operators ?? []) {
      if (!o.types.includes(t)) continue;
      if (!o.operatorField || !o.operators) return "all";
      const op = node.childForFieldName(o.operatorField)?.text;
      if (op !== undefined && o.operators.includes(op)) return "all";
    }
    if (nvp.booleanCalls || nvp.sizeCalls || nvp.booleanNameHeuristic || nvp.thrownArgCalls) {
      for (const cs of callSpecs) {
        if (!cs.types.includes(t)) continue;
        const callee = selectPath(node, cs.calleeField);
        const name = callee ? calleeName(callee) : null;
        if (!callee || !name) continue;
        const except = ix.pos.get(callee.id) ?? -1;
        if (nvp.booleanCalls?.test(name) || nvp.sizeCalls?.test(name)) return { except };
        if (nvp.booleanNameHeuristic?.test(name)) {
          // Review I2: trusted for `x.isBlank()` and `isValid(x)`, not for `x.hasPart(y)`.
          const args = selectPath(node, cs.argsField);
          if (!args || args.namedChildCount === 0) return { except };
          const recv = nvp.receiverField ? node.childForFieldName(nvp.receiverField) : null;
          return { except, receiver: recv ? ix.pos.get(recv.id) ?? -1 : -1 };
        }
        if (nvp.thrownArgCalls?.test(name)) {
          const args = selectPath(node, cs.argsField);
          const ap = args ? ix.pos.get(args.id) : undefined;
          if (ap !== undefined) return ap;
        }
      }
    }
    return null;
  };
  const facts: NonValueFacts = {
    parent,
    verdict(p) {
      let v = memo.get(p);
      if (v === undefined) memo.set(p, (v = compute(p)));
      return v;
    },
  };
  nonValueMemo.set(ix, facts);
  return facts;
}

/** Whether `v`, the verdict of a parent, puts its child at position `q` out of the value. */
export function nonValueChild(v: NonValueVerdict, q: number): boolean {
  return v === "all" || (typeof v === "number" ? v === q : v !== null && v.except !== q && v.receiver !== q);
}

/** Per file: a call's callee name (node id -> name), the LAST identifier leaf under the callee. */
const calleeMemo = new WeakMap<NodeIndex, Map<number, string | null>>();
export function calleeNameIn(ix: NodeIndex, callee: TsNode, identTypes: ReadonlySet<string>): string | null {
  let memo = calleeMemo.get(ix);
  if (!memo) calleeMemo.set(ix, (memo = new Map()));
  const cached = memo.get(callee.id);
  if (cached !== undefined) return cached;
  let name: string | null = null;
  walk(callee, (n) => { if (n.namedChildCount === 0 && identTypes.has(n.type)) name = n.text; });
  memo.set(callee.id, name);
  return name;
}

// ---------------------------------------------------------------------------
// Per-file call sites and summaries.
// ---------------------------------------------------------------------------

/** The pseudo-name the summaries track `this` under (a field write changes the object). */
const SELF = "\u0000self";

/** One call of the file, as the summaries and the taint walk read it. */
export interface CallSite {
  pos: number;
  name: string;
  /** Positions of the argument nodes, comments excluded: the index is the argument index. */
  args: number[];
  argCount?: number;
  /** No receiver at all (`helper(x)`): resolved in this file only, never narrowed across files. */
  receiverless: boolean;
  /** Position of the receiver expression, if any. */
  recv?: number;
  /** The root name of the receiver chain (`sb` of `sb.append(a).append(b)`; a field of `this`). */
  recvRoot?: string;
  /** The receiver chain is rooted at `this` (a field of the object). */
  recvSelf: boolean;
  /** Local candidates (indexes into the file's units); empty: OPEN. */
  cands: number[];
  /** In statement position (`guard(x);`). */
  statement: boolean;
  /** A boolean / size call: no mutation of its receiver. */
  nonValue: boolean;
  /** A lookup call by name (`spec.lookupCalls`, or `sast.lookupCalls`). */
  lookup: boolean;
  /** A stored-value lookup on a verified constant (`TABLES.get(k)`). */
  constLookup: boolean;
}

/** A guard an `if` statement establishes for the code after it (inline guards). */
export interface IfGuard {
  /** Position from which the guard applies (the end of the if statement). */
  from: number;
  scopeEnd: number;
  /** The checked expressions and the kind of check. */
  checked: { pos: number; kind: GuardKind }[];
}

interface Unit {
  pos: number;
  node: TsNode;
  names: string[];
  arity: UnitArity | null;
  className?: string;
  body: TsNode | null;
  overridable: boolean;
  /** Parameter names -> index among the parameters, comments excluded. */
  params: Map<string, number>;
  ret: number;
  retLookup: number;
  retVia: { param: number; via: CallRef }[];
  /** Parameters reaching a returned value through a check of that value, and the kinds of check. */
  retGuards: Map<number, Set<GuardKind>>;
  guards: Map<number, Set<GuardKind>>;
  enumGuards: { param: number; type: string }[];
  via: { param: number; via: CallRef; kinds?: GuardKind[] }[];
  egress: boolean;
  /** Positions of the nodes the summary walk looks at (built once). */
  events: number[] | null;
}

/** The call-summary view of one file. Holds CST positions: dies with the tree. */
export interface FileCallInfo {
  callables: CallableFact[];
  sites: Map<number, CallSite>;
  /** Argument position -> its call and argument index. */
  argOf: Map<number, { site: CallSite; index: number }>;
  /** Inline guards by the position they start applying at. */
  ifGuards: Map<number, IfGuard[]>;
  /** The argument's value does not reach its (locally resolved) call's result. */
  argClean(argPos: number, lookupClean: boolean): boolean;
  /** The argument reaches its local callee's result only through calls of other files. */
  argConditional(argPos: number, lookupClean: boolean): boolean;
  /**
   * The argument reaches its (locally resolved) call's result only as a value the callee
   * checked before returning it: the kinds of check, every one of which a rule must accept
   * for the result to be clean. Null: no such callee (the other verdicts stand).
   */
  resultGuard(argPos: number, lookupClean: boolean): ReadonlySet<GuardKind> | null;
  /**
   * For a lookup call (`taint.lookups: clean`): "clean" (a library / unknown receiver, or a
   * local callee that drops the argument), "open" (a project type: decided across files),
   * or "value" (it carries the argument).
   */
  lookupVerdict(site: CallSite, index: number): "clean" | "open" | "value";
  /** The guard kinds a local callee establishes for argument `index` of `site` (empty: none or open). */
  localGuard(site: CallSite, index: number): ReadonlySet<GuardKind>;
  /** Whether a call is resolved in this file. */
  isLocal(site: CallSite): boolean;
  /** Where a guard by a statement call stops applying: the end position of its block (computed on demand). */
  scopeEnd(site: CallSite): number;
  /** Whether a local callee guards argument `index` only if another file confirms it. */
  hasVia(site: CallSite, index: number): boolean;
  /** The receiver's declared type (read once, on demand). */
  recvType(site: CallSite): string | undefined;
  /** Whether another file can resolve the call (an explicit receiver of a possibly-project type). */
  resolvable(site: CallSite): boolean;
}

/** Options the engine passes (config-driven). */
export interface CallSummaryOptions {
  /** Overrides the executor's `lookupCalls` (`sast.lookupCalls`). */
  lookupCalls?: RegExp;
  /** Fixed-point rounds of the local summaries (`sast.summaryRounds`). */
  rounds?: number;
}

const infoMemo = new WeakMap<NodeIndex, FileCallInfo | null>();

/**
 * The file's {@link FileCallInfo}, once per index; null for a language whose
 * executor declares no `callSummaries` (everything keeps today's behaviour).
 */
export function fileCallInfo(ix: NodeIndex, lang: LanguageId, opts: CallSummaryOptions = {}): FileCallInfo | null {
  const known = infoMemo.get(ix);
  if (known !== undefined) return known;
  const support = getLanguageSupport(lang);
  const spec = support?.callSummaries;
  const info = support && spec ? buildInfo(ix, lang, support, spec, opts) : null;
  infoMemo.set(ix, info);
  return info;
}

/**
 * Whether a regular expression (its source text) admits only identifier-like text:
 * character classes and literals of `safe` characters, `\d` / `\w`, groups, alternation
 * and quantifiers — never `.`, a negated class, `\S` / `\W`, or an unsafe character
 * (a quote, `;`, `/`, `:`). White space (`\s`, a space) is admitted only in a pattern
 * of FIXED WORDS: every other free choice is a digit (`\d`, `[0-9]`), every letter one the
 * pattern spells out (`\d{1,4}\s*(hours?|days?)`). With a class of letters or `\w` beside
 * it, white space would let the text spell words of its own (`1 OR 1`). An unparseable
 * pattern is open.
 */
export function closedPattern(re: string, safe: RegExp): boolean {
  if (re.length === 0) return false;
  const META = "()|?*+^$";
  let i = 0;
  /** White space is admitted somewhere; some class (or `\w`) admits more than digits. */
  let space = false;
  let free = false;
  const escape = (j: number): boolean => {
    const n = re[j];
    if (n === undefined) return false;
    if (n === "d") return true;
    if (n === "w") { free = true; return true; }
    if (n === "s") { space = true; return true; }
    if (/[A-Za-z0-9]/.test(n)) return false; // \s \S \W \D \b \p ... admit other text or are not literals
    return safe.test(n);
  };
  while (i < re.length) {
    const c = re[i]!;
    if (c === "\\") { if (!escape(i + 1)) return false; i += 2; continue; }
    if (c === ".") return false;
    if (c === "[") {
      if (re[i + 1] === "^") return false;
      let j = i + 1;
      let any = false;
      for (; j < re.length && re[j] !== "]"; j++) {
        const d = re[j]!;
        if (d === "\\") { if (!escape(j + 1)) return false; j++; any = true; continue; }
        if (d === "[" ) return false; // nested / intersection classes: not inspected
        const to = re[j + 2];
        if (re[j + 1] === "-" && to !== undefined && to !== "]") {
          const ok = (/[0-9]/.test(d) && /[0-9]/.test(to)) || (/[a-z]/.test(d) && /[a-z]/.test(to)) || (/[A-Z]/.test(d) && /[A-Z]/.test(to));
          if (!ok || d > to) return false;
          if (!/[0-9]/.test(d)) free = true;
          j += 2; any = true; continue;
        }
        if (d === " ") { space = true; any = true; continue; }
        if (!safe.test(d)) return false;
        if (!/[0-9]/.test(d)) free = true;
        any = true;
      }
      if (j >= re.length || !any) return false;
      i = j + 1;
      continue;
    }
    if (c === "{") {
      const k = re.indexOf("}", i);
      if (k < 0 || !/^\{\d+(,\d*)?\}$/.test(re.slice(i, k + 1))) return false;
      i = k + 1;
      continue;
    }
    if (META.includes(c)) { i++; continue; }
    if (c === " ") { space = true; i++; continue; }
    if (!safe.test(c)) return false;
    i++;
  }
  return !(space && free);
}

function buildInfo(
  ix: NodeIndex, lang: LanguageId, support: LanguageSupport, spec: CallSummarySpec, opts: CallSummaryOptions,
): FileCallInfo {
  const identTypes = new Set(support.identifierNodeTypes);
  const fnTypes = new Set(support.functionNodeTypes);
  const literalTypes = new Set(support.literalNodeTypes);
  const commentTypes = support.commentTypes ?? [];
  const memberTypes = new Set(support.memberAccessTypes ?? []);
  const rt = support.receiverTypes;
  const selfTypes = new Set(rt?.selfTypes ?? []);
  const parent = parentPositions(ix);
  const lookupRe = opts.lookupCalls ?? spec.lookupCalls;
  const nvp = support.nonValuePositions;
  const nameOf = (callee: TsNode) => calleeNameIn(ix, callee, identTypes);
  const nv = nvp ? nonValueFacts(ix, nvp, support.callSpecs, nameOf) : null;
  const posOf = (n: TsNode | null | undefined): number | undefined => (n ? ix.pos.get(n.id) : undefined);
  const has = (types: readonly string[] | undefined, p: number) => types !== undefined && types.includes(ix.type[p]!);
  const conditionalTypes = new Set<string>([...spec.ifTypes, ...(nvp?.fields ?? []).flatMap((f) => f.types), ...spec.logical.types]);
  const indexTypes = new Set(spec.indexAccessTypes);
  const libraryTypes = rt?.libraryTypes;
  const localEnums = new Set((support.classTable?.(ix.nodes[0]!) ?? []).filter((c) => c.enum).map((c) => c.name));

  // --- units -----------------------------------------------------------------
  const units: Unit[] = [];
  for (let p = 0; p < ix.type.length; p++) {
    if (!fnTypes.has(ix.type[p]!)) continue;
    const node = ix.nodes[p]!;
    const names = unitNames(node, lang);
    if (names.length === 0) continue;
    const className = rt?.enclosingClass(node) ?? undefined;
    const params = new Map<string, number>();
    let k = 0;
    for (const c of selectPath(node, support.paramsField)?.namedChildren ?? []) {
      if (commentTypes.includes(c.type)) continue;
      for (const name of bindingLeafNames(c, lang)) if (!params.has(name)) params.set(name, k);
      k++;
    }
    units.push({
      pos: p, node, names, arity: unitArity(node, lang), ...(className ? { className } : {}),
      body: node.childForFieldName(spec.bodyField), overridable: spec.overridable(node), params,
      ret: ALL, retLookup: ALL, retVia: [], retGuards: new Map(), guards: new Map(), enumGuards: [], via: [], egress: false, events: null,
    });
  }
  const unitNameSet = new Set(units.flatMap((u) => u.names));
  /** A call's argument index as the callee's parameter index (a variadic tail is its last parameter). */
  const paramFor = (u: { arity: UnitArity | null }, index: number): number =>
    u.arity?.varargs ? Math.min(index, u.arity.paramCount - 1) : index;

  // --- exits and scopes ------------------------------------------------------
  const exits = (p: number, types: readonly string[]): boolean => {
    // A statement that always leaves: an exit statement, or a block whose last statement is one.
    if (types.includes(ix.type[p]!)) return true;
    if (!has(spec.blockTypes, p)) return false;
    const kids = ix.nodes[p]!.namedChildren.filter((c) => !commentTypes.includes(c.type));
    const lp = posOf(kids[kids.length - 1]);
    return lp !== undefined && exits(lp, types);
  };
  const exitTypes = [...spec.throwTypes, ...spec.returnTypes];
  /** Every catch clause of the try at `tryPos` leaves by one of `types`. */
  const catchesExit = (tryPos: number, types: readonly string[]): boolean => {
    const catches = ix.nodes[tryPos]!.namedChildren.filter((c) => spec.catchTypes?.includes(c.type));
    return catches.length > 0 && catches.every((c) => {
      const b = posOf(c.childForFieldName(spec.bodyField));
      return b !== undefined && exits(b, types);
    });
  };
  const isTryBody = (block: number): number => {
    const t = parent[block]!;
    return t >= 0 && has(spec.tryTypes, t) && ix.nodes[t]!.childForFieldName(spec.bodyField)?.id === ix.nodes[block]!.id ? t : -1;
  };
  /**
   * Where a guard by the statement at `from` stops applying (the CALLER's side): the end of
   * the block holding it — or, for a try body whose every catch clause throws or returns,
   * of the block holding the try. A statement not directly in a block guards nothing after itself.
   */
  const blockEnd = (from: number): number => {
    let stmt = from;
    for (;;) {
      const q = parent[stmt]!;
      if (q < 0 || !has(spec.blockTypes, q)) return stmt + ix.size[stmt]!;
      const t = isTryBody(q);
      if (t >= 0 && catchesExit(t, exitTypes)) { stmt = t; continue; }
      return q + ix.size[q]!;
    }
  };

  // --- constants ---------------------------------------------------------------
  const constMemo = new Map<string, boolean>();
  /** Built only from literals, constant names and collection factories / constructors of them. */
  const constantBuilt = (p: number): boolean => {
    if (literalTypes.has(ix.type[p]!)) return true;
    const text = ix.nodes[p]!.text;
    if (spec.constantReceiver.test(text)) return true;
    const kids = ix.nodes[p]!.namedChildren.filter((c) => !commentTypes.includes(c.type));
    const site = sites.get(p);
    if (site) {
      const recvText = site.recv !== undefined ? ix.nodes[site.recv]!.text : "";
      if (!spec.constantFactories.test(`${recvText}.${site.name}`)) return false;
      return site.args.every(constantBuilt);
    }
    // An object creation / element wrapper: every named child (type names included) constant-built or a type.
    return kids.length > 0 && kids.every((c) => {
      const cp = posOf(c);
      if (cp === undefined) return false;
      if (literalTypes.has(c.type) || spec.constantReceiver.test(c.text)) return true;
      if (/^[A-Z][\w$.<>, ]*$/.test(c.text)) return true; // a type name (`SoftDeleteSpec`, `HashSet<>`)
      return c.namedChildCount > 0 && constantBuilt(cp);
    });
  };
  /**
   * The receiver at `p` is a CONSTANT collection: built inline from literals (`Set.of("a")`),
   * or a same-file `static final` field initialized from literals and constant factories that
   * is either immutable (`Set.of`, `Map.ofEntries`) or private and never changed in the file.
   */
  const isConstant = (p: number): boolean => {
    const site = sites.get(p);
    if (site) {
      const recvText = site.recv !== undefined ? ix.nodes[site.recv]!.text : "";
      return spec.constantFactories.test(`${recvText}.${site.name}`) && site.args.every(constantBuilt);
    }
    const text = ix.nodes[p]!.text;
    if (!spec.constantReceiver.test(text)) return false;
    const name = text.replace(/^.*\./, "");
    const key = `${name}@${rt?.enclosingClass(ix.nodes[p]!) ?? ""}`;
    const known = constMemo.get(key);
    if (known !== undefined) return known;
    let ok = false;
    const field = spec.fieldDeclaration(name, ix.nodes[p]!);
    const m = spec.constantModifiers;
    const ip = posOf(field?.init);
    if (field && ip !== undefined && field.modifiers.includes(m.static) && field.modifiers.includes(m.final) && constantBuilt(ip)) {
      const init = sites.get(ip);
      const immutable = init !== undefined && spec.immutableFactories.test(`${init.recv !== undefined ? ix.nodes[init.recv]!.text : ""}.${init.name}`);
      ok = immutable || (field.modifiers.includes(m.private)
        && ![...sites.values()].some((s) => s.recv !== undefined && s.recvRoot === name && spec.mutatingCalls.test(s.name)));
    }
    constMemo.set(key, ok);
    return ok;
  };

  // --- call sites ------------------------------------------------------------
  const sites = new Map<number, CallSite>();
  const argOf = new Map<number, { site: CallSite; index: number }>();
  const recvMemo = new Map<number, string | null>();
  const recvTypeOf = (site: CallSite): string | undefined => {
    let t = recvMemo.get(site.pos);
    if (t === undefined) recvMemo.set(site.pos, (t = callReceiverType(ix.nodes[site.pos]!, lang)));
    return t ?? undefined;
  };
  for (let p = 0; p < ix.type.length; p++) {
    const t = ix.type[p]!;
    for (const cs of support.callSpecs) {
      if (!cs.types.includes(t)) continue;
      const n = ix.nodes[p]!;
      const callee = selectPath(n, cs.calleeField);
      const argList = selectPath(n, cs.argsField);
      const name = callee ? nameOf(callee) : null;
      if (!callee || !argList || !name) continue;
      const args = argList.namedChildren.filter((a) => !commentTypes.includes(a.type)).map((a) => posOf(a) ?? -1);
      const methodCall = rt !== undefined && rt.callTypes.includes(t);
      const recvNode = methodCall ? n.childForFieldName(rt!.receiverField) : null;
      let root: TsNode | null = recvNode;
      let self = false;
      while (root && root.namedChildCount > 0) {
        if (rt && rt.callTypes.includes(root.type)) root = root.childForFieldName(rt.receiverField);
        else if (memberTypes.has(root.type) || indexTypes.has(root.type)) {
          // `this.buf.append(p)`: the field stands for the object (`return this.buf.toString()` reads it).
          const obj = root.namedChildren[0];
          if (obj && selfTypes.has(obj.type)) { self = true; root = root.namedChildren[root.namedChildCount - 1] ?? null; break; }
          root = obj ?? null;
        } else break;
      }
      if (root && selfTypes.has(root.type)) self = true;
      const argCount = support.arity ? args.length : undefined;
      const site: CallSite = {
        pos: p, name, args, ...(argCount !== undefined ? { argCount } : {}),
        receiverless: methodCall && recvNode === null,
        ...(recvNode ? { recv: posOf(recvNode) } : {}),
        ...(root && identTypes.has(root.type) ? { recvRoot: root.text } : self ? { recvRoot: SELF } : {}),
        recvSelf: self,
        cands: [], statement: parent[p]! >= 0 && has(spec.statementTypes, parent[p]!),
        nonValue: (nvp?.booleanCalls?.test(name) ?? false) || (nvp?.sizeCalls?.test(name) ?? false),
        lookup: recvNode !== null && lookupRe.test(name),
        constLookup: false,
      };
      sites.set(p, site);
      args.forEach((a, index) => { if (a >= 0) argOf.set(a, { site, index }); });
      break;
    }
  }
  for (const site of sites.values()) {
    site.constLookup = site.recv !== undefined && spec.constantLookups.test(site.name) && isConstant(site.recv);
    if (!unitNameSet.has(site.name)) continue;
    // Local resolution: a receiverless or `this` call reaches this file's same-name methods
    // (an outer class's from an inner one); an explicit receiver, its declared class's. A
    // method a subclass may override is decided across files, overrides included.
    let cands: number[];
    const n = ix.nodes[site.pos]!;
    const recvNode = site.recv !== undefined ? ix.nodes[site.recv]! : null;
    if (site.receiverless || (recvNode !== null && selfTypes.has(recvNode.type))) {
      cands = units.flatMap((u, k) => (u.names.includes(site.name) && arityTakes(u.arity?.paramCount, u.arity?.varargs, site.argCount) ? [k] : []));
    } else {
      const t = recvTypeOf(site);
      cands = t === undefined ? [] : units.flatMap((u, k) => (u.className === t && u.names.includes(site.name)
        && arityTakes(u.arity?.paramCount, u.arity?.varargs, site.argCount) ? [k] : []));
    }
    // Same-arity overloads (`syntacticViolations(String)` / `(URI)`): an argument whose
    // declared type is known keeps only the overloads declaring that parameter type.
    if (cands.length > 1 && rt) cands = byArgumentTypes(site, cands);
    if (cands.some((k) => units[k]!.overridable || !units[k]!.body)) cands = [];
    void n;
    site.cands = cands;
  }

  /** The overloads among `cands` whose declared parameter types fit the arguments' known declared types. */
  function byArgumentTypes(site: CallSite, cands: number[]): number[] {
    const at = ix.nodes[site.pos]!;
    const argTypes = site.args.map((a) => (a >= 0 && identTypes.has(ix.type[a]!) ? rt!.declaredType(ix.nodes[a]!.text, at) : null));
    if (argTypes.every((t) => t === null)) return cands;
    const fit = cands.filter((k) => {
      const u = units[k]!;
      const byIndex = new Map<number, string>();
      for (const [name, i] of u.params) byIndex.set(i, name);
      return argTypes.every((t, j) => {
        if (t === null) return true;
        const pn = byIndex.get(paramFor(u, j));
        const pt = pn !== undefined && u.body ? rt!.declaredType(pn, u.body) : null;
        return pt === null || pt === t;
      });
    });
    return fit.length > 0 ? fit : cands;
  }

  // --- local verdicts (memoised once the summaries settle) --------------------
  let settled = false;
  const verdictMemo = new Map<string, unknown>();
  const memo = <T>(key: string, f: () => T): T => {
    if (!settled) return f();
    if (verdictMemo.has(key)) return verdictMemo.get(key) as T;
    const v = f();
    verdictMemo.set(key, v);
    return v;
  };
  const cleanFor = (site: CallSite, index: number, lookupClean: boolean): boolean => memo(`c${site.pos}:${index}:${lookupClean ? 1 : 0}`, () => {
    if (site.cands.length === 0) return false;
    return site.cands.every((k) => {
      const u = units[k]!;
      const pi = paramFor(u, index);
      return pi < MAX_PARAMS && ((lookupClean ? u.retLookup : u.ret) & bit(pi)) === 0 && !u.retVia.some((v) => v.param === pi) && !u.retGuards.has(pi);
    });
  });
  /** Clean but for returns of a checked value: the kinds of check (see FileCallInfo.resultGuard). */
  const resultGuardFor = (site: CallSite, index: number, lookupClean: boolean): ReadonlySet<GuardKind> | null => memo(`r${site.pos}:${index}:${lookupClean ? 1 : 0}`, () => {
    if (site.cands.length === 0) return null;
    const kinds = new Set<GuardKind>();
    for (const k of site.cands) {
      const u = units[k]!;
      const pi = paramFor(u, index);
      if (pi >= MAX_PARAMS || ((lookupClean ? u.retLookup : u.ret) & bit(pi)) !== 0 || u.retVia.some((v) => v.param === pi)) return null;
      for (const g of u.retGuards.get(pi) ?? []) kinds.add(g);
    }
    return kinds.size > 0 ? kinds : null;
  });
  /** The argument reaches a LOCAL callee's result only through calls of other files (cut later, perhaps). */
  const condFor = (site: CallSite, index: number, lookupClean: boolean): boolean => memo(`d${site.pos}:${index}:${lookupClean ? 1 : 0}`, () => {
    if (site.cands.length === 0) return false;
    return site.cands.every((k) => {
      const u = units[k]!;
      const pi = paramFor(u, index);
      return pi < MAX_PARAMS && ((lookupClean ? u.retLookup : u.ret) & bit(pi)) === 0 && !u.retGuards.has(pi);
    }) && site.cands.some((k) => units[k]!.retVia.some((v) => v.param === paramFor(units[k]!, index)));
  });
  // A receiverless call resolves in its own class's hierarchy (overrides included): failing
  // to find the callee there (a static import, an outer class's method) only keeps the taint.
  const resolvable = (site: CallSite): boolean => {
    const t = recvTypeOf(site);
    return t !== undefined && !(libraryTypes?.test(t) ?? false);
  };
  /** A call only another file can resolve: no local candidate, a possibly-project receiver type. */
  const openRef = (site: CallSite, index: number, lookupCall = false): CallRef | null => {
    if (site.cands.length > 0 || !resolvable(site)) return null;
    return {
      name: site.name, argIndex: index, ...(site.argCount !== undefined ? { argCount: site.argCount } : {}),
      recvType: recvTypeOf(site)!, ...(lookupCall ? { lookupCall: true as const } : {}),
    };
  };
  const lookupVerdict = (site: CallSite, index: number): "clean" | "open" | "value" => {
    if (site.cands.length > 0) return cleanFor(site, index, true) ? "clean" : "value";
    return resolvable(site) ? "open" : "clean";
  };
  const guardFor = (site: CallSite, index: number): ReadonlySet<GuardKind> => memo(`g${site.pos}:${index}`, () => {
    if (site.cands.length === 0) return new Set<GuardKind>();
    let out: GuardKind[] | null = null;
    for (const k of site.cands) {
      const g = units[k]!.guards.get(paramFor(units[k]!, index)) ?? new Set<GuardKind>();
      out = out === null ? [...g] : out.filter((x) => g.has(x));
    }
    return new Set(out ?? []);
  });
  const hasVia = (site: CallSite, index: number): boolean => site.cands.some((k) => {
    const u = units[k]!;
    const pi = paramFor(u, index);
    return u.via.some((v) => v.param === pi) || u.enumGuards.some((g) => g.param === pi);
  });

  // --- checks ------------------------------------------------------------------
  const unwrap = (p: number): number => {
    let q = p;
    while (has(spec.wrapperTypes, q) && ix.nodes[q]!.namedChildCount === 1) q = posOf(ix.nodes[q]!.namedChildren[0]) ?? q;
    return q;
  };
  /** The string a pattern argument denotes: a literal, or a same-file static final string constant. */
  const patternText = (p: number): string | null => {
    const lit = spec.stringValue(ix.nodes[p]!);
    if (lit !== null) return lit;
    if (!identTypes.has(ix.type[p]!) && !memberTypes.has(ix.type[p]!)) return null;
    const name = ix.nodes[p]!.text.replace(/^.*\./, "");
    const f = spec.fieldDeclaration(name, ix.nodes[p]!);
    const m = spec.constantModifiers;
    if (!f || !f.init || !f.modifiers.includes(m.static) || !f.modifiers.includes(m.final)) return null;
    return spec.stringValue(f.init);
  };
  const checkedBy = (p: number): { pos: number; kind: GuardKind } | null => {
    const s = sites.get(p);
    if (!s || s.recv === undefined) return null;
    if (spec.allowChecks.test(s.name) && s.args.length > 0 && isConstant(s.recv)) return { pos: s.args[0]!, kind: "allowlist" };
    if (spec.patternChecks.test(s.name) && s.args.length === 1 && s.args[0]! >= 0) {
      const re = patternText(s.args[0]!);
      return re !== null && closedPattern(re, spec.patternSafeChars) ? { pos: s.recv, kind: "pattern" } : null;
    }
    return null;
  };
  /** The checks known true after a condition evaluated to `truth`. */
  const facts = (p: number, truth: boolean, out: { pos: number; kind: GuardKind }[]): void => {
    const q = unwrap(p);
    const node = ix.nodes[q]!;
    if (has(spec.negation.types, q) && node.childForFieldName(spec.negation.operatorField)?.text === spec.negation.operator) {
      const operand = posOf(node.namedChildren[node.namedChildCount - 1]);
      if (operand !== undefined) facts(operand, !truth, out);
      return;
    }
    if (has(spec.logical.types, q)) {
      const op = node.childForFieldName(spec.logical.operatorField)?.text;
      if ((truth && op === spec.logical.and) || (!truth && op === spec.logical.or)) {
        const l = posOf(node.namedChildren[0]);
        const r = posOf(node.namedChildren[node.namedChildCount - 1]);
        if (l !== undefined) facts(l, truth, out);
        if (r !== undefined) facts(r, truth, out);
      }
      return;
    }
    if (truth) {
      const c = checkedBy(q);
      if (c !== null) out.push(c);
    }
  };
  /** The expressions an `if` at `p` leaves checked for the code after it, when its failure branch exits by `types`. */
  const ifChecks = (p: number, types: readonly string[]): { pos: number; kind: GuardKind }[] => {
    const n = ix.nodes[p]!;
    const cond = posOf(n.childForFieldName(spec.ifFields.condition));
    if (cond === undefined) return [];
    const out: { pos: number; kind: GuardKind }[] = [];
    const cons = posOf(n.childForFieldName(spec.ifFields.consequence));
    const alt = posOf(n.childForFieldName(spec.ifFields.alternative));
    if (cons !== undefined && exits(cons, types)) facts(cond, false, out);
    if (alt !== undefined && exits(alt, types)) facts(cond, true, out);
    return out;
  };

  // Inline guards (any if, any block): a failure branch that throws or returns.
  const ifGuards = new Map<number, IfGuard[]>();
  for (let p = 0; p < ix.type.length; p++) {
    if (!has(spec.ifTypes, p)) continue;
    const checked = ifChecks(p, exitTypes);
    if (checked.length === 0) continue;
    const from = p + ix.size[p]!;
    const list = ifGuards.get(from) ?? [];
    list.push({ from, scopeEnd: blockEnd(p), checked });
    ifGuards.set(from, list);
  }

  /**
   * The checks the name `name` has passed on every way to the return at `p` of the unit at
   * `unitPos`: the condition of an `if` whose branch holds the return
   * (`if (ALLOWED.contains(x)) return x;`), or an earlier `if` of an enclosing block whose
   * failure branch left (`if (!x.matches("[a-z]+")) return "id"; return x;`). The checked
   * expression is the bare name, and the name does not occur again between the check and
   * the return: nothing can have changed what it holds.
   */
  const returnChecks = (unitPos: number, p: number, name: string): Set<GuardKind> => {
    const kinds = new Set<GuardKind>();
    const consider = (checked: readonly { pos: number; kind: GuardKind }[]): void => {
      for (const c of checked) {
        const cq = unwrap(c.pos);
        if (ix.size[cq] !== 1 || !identTypes.has(ix.type[cq]!) || ix.leafText[cq] !== name) continue;
        let again = false;
        for (let q = cq + 1; q < p && !again; q++) again = ix.size[q] === 1 && identTypes.has(ix.type[q]!) && ix.leafText[q] === name;
        if (!again) kinds.add(c.kind);
      }
    };
    const within = (q: number, block: number | undefined): boolean => block !== undefined && q >= block && q < block + ix.size[block]!;
    for (let q = parent[p]!; q >= 0 && q !== unitPos; q = parent[q]!) {
      if (!has(spec.ifTypes, q)) continue;
      const n = ix.nodes[q]!;
      const cond = posOf(n.childForFieldName(spec.ifFields.condition));
      if (cond === undefined) continue;
      const out: { pos: number; kind: GuardKind }[] = [];
      if (within(p, posOf(n.childForFieldName(spec.ifFields.consequence)))) facts(cond, true, out);
      else if (within(p, posOf(n.childForFieldName(spec.ifFields.alternative)))) facts(cond, false, out);
      consider(out);
    }
    for (const list of ifGuards.values()) for (const g of list) if (g.from > unitPos && g.from <= p && p < g.scopeEnd) consider(g.checked);
    return kinds;
  };

  /** `p` sits in a straight-line statement of the body (`spec.straightStatements`), never under a branch. */
  const straight = (p: number, bodyPos: number | undefined): boolean => {
    let q = p;
    while (q >= 0 && parent[q] !== bodyPos) q = parent[q]!;
    return q >= 0 && has(spec.straightStatements, q);
  };
  /**
   * `p` is on the guard CALLEE's main path: every way out of the body passes it. Between it
   * and its statement no condition, ternary or nested function; above the statement only
   * blocks, loops (egress: per element) and try bodies whose every catch THROWS (a catch
   * that returns lets the call succeed unchecked).
   */
  const onMainPath = (p: number, bodyPos: number | undefined): boolean => {
    let q = p;
    // up to the statement: the node whose parent is a block (or the body)
    while (q >= 0 && parent[q] !== bodyPos && !has(spec.blockTypes, parent[q]!)) {
      q = parent[q]!;
      if (q === bodyPos) return true;
      if (q !== p && (conditionalTypes.has(ix.type[q]!) || fnTypes.has(ix.type[q]!) || has(spec.branchTypes, q)) && !has(spec.loopTypes, q)) return false;
    }
    for (let b = parent[q]!; b >= 0 && b !== bodyPos; ) {
      if (!has(spec.blockTypes, b)) return false;
      const t = isTryBody(b);
      if (t >= 0) {
        if (!catchesExit(t, spec.throwTypes)) return false;
        b = parent[t]!;
        continue;
      }
      const up = parent[b]!;
      if (up === bodyPos) return true;
      if (has(spec.loopTypes, up)) { b = parent[up]!; continue; }
      if (has(spec.blockTypes, up)) { b = up; continue; }
      return false;
    }
    return true;
  };

  /** A nested function's parameter names (a bare `x -> ...` parameter list is the name itself). */
  const lambdaParams = (fn: TsNode): string[] => {
    const params = selectPath(fn, support.paramsField);
    if (params && identTypes.has(params.type)) return [params.text];
    return paramBindings(fn, lang).map((b) => b.name);
  };
  const eventTypes = new Set<string>([
    ...fnTypes, ...support.assignmentSpecs.flatMap((s) => s.types), ...(spec.loopBindings ?? []).flatMap((l) => l.types),
    ...spec.returnTypes, ...spec.throwTypes, ...spec.ifTypes,
  ]);
  const eventsOf = (u: Unit): number[] => {
    if (u.events) return u.events;
    const out: number[] = [];
    const end = u.pos + ix.size[u.pos]!;
    for (let p = u.pos + 1; p < end; p++) if (eventTypes.has(ix.type[p]!) || sites.has(p)) out.push(p);
    return (u.events = out);
  };

  const summarize = (u: Unit, lookupClean: boolean, withGuards: boolean): void => {
    const deps = new Map<string, number>();
    /** Conditional dependences per name: `bits` reach it unless the call `via` is cut. */
    const cdeps = new Map<string, CondDep[]>();
    /** Names sharing one object (`a = sb`): a change through one is a change through all. */
    const alias = new Map<string, Set<string>>();
    const locals = new Set<string>(u.params.keys());
    for (const [name, i] of u.params) deps.set(name, bit(i));
    const reassigned = new Set<string>();
    /** The parameter the expression at `e` IS (its bare, never reassigned name): a guard vets that, not what it derives. */
    const paramOf = (e: number): number => {
      if (ix.size[e] !== 1 || !identTypes.has(ix.type[e]!)) return 0;
      const name = ix.leafText[e]!;
      const i = u.params.get(name);
      return i === undefined || reassigned.has(name) ? 0 : bit(i);
    };
    const bodyPos = posOf(u.body);
    /** The deps key a leaf reads: its name, or the object for `this`. */
    const keyOf = (q: number): string | null =>
      identTypes.has(ix.type[q]!) ? ix.leafText[q]! : selfTypes.has(ix.type[q]!) ? SELF : null;
    /**
     * What reaches the value of the expression at `e`: `hard` parameters, and `conds` —
     * parameters reaching it only through a call another file decides.
     */
    const split = (e: number): { hard: number; conds: CondDep[] } => {
      let hard = 0;
      const conds: CondDep[] = [];
      const stop = e + ix.size[e]!;
      for (let q = e; q < stop; q++) {
        if (ix.size[q] !== 1) continue;
        const name = keyOf(q);
        if (name === null) continue;
        const d = deps.get(name) ?? 0;
        const c = cdeps.get(name);
        if (!d && !c) continue;
        if (!c && (hard | d) === hard) continue;
        const path = pathOf(q, e);
        if (path === null) continue;
        if (path.length === 0) hard |= d;
        else if (d) for (const via of path) conds.push({ bits: d, via });
        if (c) conds.push(...c);
      }
      return { hard, conds: capConds(conds, (b) => { hard |= b; }) };
    };
    /** Parameters whose value reaches the value of the expression at `e`, conditionally or not. */
    const depsOf = (e: number): number => {
      const r = split(e);
      let out = r.hard;
      for (const c of r.conds) out |= c.bits;
      return out;
    };
    /**
     * The path from a leaf up to `e`: null when cut (a non-value position, a constant /
     * lookup call, a local callee that drops the argument), else the cross-file calls it
     * crosses — an entry per alternative way the path could still be cut (empty: none).
     */
    const pathOf = (leaf: number, e: number): CallRef[] | null => {
      let open: CallRef[] = [];
      for (let q = leaf; q !== e && q >= 0; q = parent[q]!) {
        const par = parent[q]!;
        if (par < 0) break;
        if (nv && nonValueChild(nv.verdict(par), q)) return null;
        const a = argOf.get(q);
        if (!a) continue;
        if (a.site.constLookup || cleanFor(a.site, a.index, lookupClean)) return null;
        if (lookupClean && a.site.lookup && a.site.cands.length === 0) {
          if (!resolvable(a.site)) return null; // a library / unknown store: the stored value
          if (open.length === 0) open = [openRef(a.site, a.index, true)!];
          continue;
        }
        // One cut call anywhere on the path is enough: keep the first (closest to the leaf).
        if (open.length > 0) continue;
        if (condFor(a.site, a.index, lookupClean)) {
          open = a.site.cands.flatMap((k) => units[k]!.retVia.filter((v) => v.param === paramFor(units[k]!, a.index)).map((v) => v.via));
          continue;
        }
        const ref = openRef(a.site, a.index);
        if (ref) open = [ref];
      }
      return open;
    };
    const group = (name: string): Iterable<string> => alias.get(name) ?? [name];
    let changed = false;
    const bumpOne = (name: string, d: number): void => {
      const before = deps.get(name) ?? 0;
      if ((before | d) !== before) { deps.set(name, before | d); changed = true; }
    };
    const bump = (name: string, d: number): void => { if (d) for (const n of group(name)) bumpOne(n, d); };
    const bumpSplit = (name: string, r: { hard: number; conds: CondDep[] }): void => {
      bump(name, r.hard);
      if (r.conds.length === 0) return;
      for (const n of group(name)) {
        const before = cdeps.get(n) ?? [];
        const next = capConds([...before, ...r.conds], (b) => bumpOne(n, b));
        if (next.length !== before.length) changed = true;
        cdeps.set(n, next);
      }
    };
    /** The name an object-valued expression stands for: `sb`, `a.b` -> a, `parts[i]` -> parts, `this.q` -> q (and the object). */
    const rootOf = (p: number): { name: string; self: boolean } | null => {
      let q = p;
      for (;;) {
        if (identTypes.has(ix.type[q]!)) return { name: ix.leafText[q] ?? ix.nodes[q]!.text, self: false };
        if (selfTypes.has(ix.type[q]!)) return { name: SELF, self: true };
        if (!memberTypes.has(ix.type[q]!) && !indexTypes.has(ix.type[q]!)) return null;
        const obj = ix.nodes[q]!.namedChildren[0];
        if (obj && selfTypes.has(obj.type)) {
          const f = ix.nodes[q]!.namedChildren[ix.nodes[q]!.namedChildCount - 1];
          return f && identTypes.has(f.type) ? { name: f.text, self: true } : { name: SELF, self: true };
        }
        const op = posOf(obj);
        if (op === undefined) return null;
        q = op;
      }
    };
    /** A write to (a part of) `r`: the object changes; a field (not a local) changes the object too. */
    const write = (r: { name: string; self: boolean }, v: { hard: number; conds: CondDep[] }): void => {
      bumpSplit(r.name, v);
      if (r.self || !locals.has(r.name)) bumpSplit(SELF, v);
    };

    let ret = 0;
    let retVia: CondDep[] = [];
    /** Parameters reaching a returned value that was checked first, per kind of check. */
    const retChecked = new Map<GuardKind, number>();
    /**
     * The return at `p` hands back only checked values: every name its value `v` reads that
     * a parameter reaches is a local the function checked on the way (see returnChecks).
     * Records what reaches it per kind of check; false: an ordinary return.
     */
    const checkedReturn = (p: number, v: number): boolean => {
      const found: { kind: GuardKind; bits: number }[] = [];
      const stop = v + ix.size[v]!;
      for (let q = v; q < stop; q++) {
        if (ix.size[q] !== 1) continue;
        const name = keyOf(q);
        if (name === null) continue;
        let bits = deps.get(name) ?? 0;
        for (const c of cdeps.get(name) ?? []) bits |= c.bits;
        if (!bits) continue;
        if (name === SELF || !locals.has(name)) return false;
        const kinds = returnChecks(u.pos, p, name);
        const kind: GuardKind | null = kinds.has("allowlist") ? "allowlist" : kinds.has("pattern") ? "pattern" : null;
        if (kind === null) return false;
        found.push({ kind, bits });
      }
      if (found.length === 0) return false;
      for (const f of found) retChecked.set(f.kind, (retChecked.get(f.kind) ?? 0) | f.bits);
      return true;
    };
    const egressBits: number[] = [];
    const egressVars = new Map<string, number>();
    const guards = new Map<number, Set<GuardKind>>();
    const enumGuards: { param: number; type: string }[] = [];
    const via: { param: number; via: CallRef; kinds?: GuardKind[] }[] = [];
    const guard = (bits: number, kind: GuardKind) => {
      for (let i = 0; i < MAX_PARAMS; i++) if (bits & bit(i)) { const s = guards.get(i) ?? new Set<GuardKind>(); s.add(kind); guards.set(i, s); }
    };
    let egress = false;
    // A normal return before a check means the check does not dominate every exit.
    let firstReturn = Infinity;
    const events = eventsOf(u);
    for (const p of events) if (has(spec.returnTypes, p)) {
      let nestedFn = false;
      for (let q = parent[p]!; q >= 0 && q !== u.pos; q = parent[q]!) if (fnTypes.has(ix.type[q]!)) { nestedFn = true; break; }
      if (!nestedFn) { firstReturn = p; break; }
    }
    const guarded = (p: number): boolean => withGuards && p < firstReturn && onMainPath(p, bodyPos);

    // Iterate to a fixed point: a loop carries a value from one iteration's assignment to an
    // earlier statement of the next (`r = t; t = p;`). Guards are read on the first walk only.
    for (let iter = 0; iter < 4; iter++) {
      changed = false;
      const first = iter === 0;
      const nested: number[] = []; // end positions of nested function units being walked
      for (const p of events) {
        while (nested.length > 0 && nested[nested.length - 1]! <= p) nested.pop();
        const t = ix.type[p]!;
        const top = nested.length === 0;
        if (fnTypes.has(t)) {
          // A lambda passed to a call sees what the call's receiver and other arguments hold.
          const a = argOf.get(p);
          const names = lambdaParams(ix.nodes[p]!);
          for (const name of names) locals.add(name);
          if (a) {
            let d = a.site.recv !== undefined ? depsOf(a.site.recv) : 0;
            for (const o of a.site.args) if (o >= 0 && o !== p) d |= depsOf(o);
            for (const name of names) bump(name, d);
          }
          nested.push(p + ix.size[p]!);
          continue;
        }
        for (const s of support.assignmentSpecs) {
          if (!s.types.includes(t)) continue;
          const n = ix.nodes[p]!;
          const lhsNode = selectPath(n, s.lhs);
          // A nested-scope target (a block parameter) is that nested function's
          // local, declared by the function-unit branch above, not a write here.
          // It gets no receiver deps (the block is not one of the call's arguments).
          if (lhsNode && Array.isArray(s.lhs) && nestedScopeOf(n, lhsNode, fnTypes)) continue;
          const lp = posOf(lhsNode), rp = posOf(selectPath(n, s.rhs));
          if (lp === undefined || rp === undefined || lp === rp) continue;
          // A function value carries what it captures (`() -> "..." + p`, later `.get()`).
          const r = split(rp);
          const op = spec.assignOperator.types.includes(t) ? n.childForFieldName(spec.assignOperator.field)?.text : undefined;
          if (identTypes.has(ix.type[lp]!)) {
            const name = ix.nodes[lp]!.text;
            if (s.declares) locals.add(name);
            if (first) reassigned.add(name);
            const field = !locals.has(name);
            // Only a plain `=` in a straight-line statement of the body REPLACES what the name holds.
            const replace = (op === undefined || op === spec.assignOperator.plain) && straight(p, bodyPos);
            if (replace) {
              if (deps.get(name) !== r.hard) changed = true;
              deps.set(name, r.hard);
              if (r.conds.length > 0) cdeps.set(name, r.conds);
              else cdeps.delete(name);
              alias.get(name)?.delete(name);
              alias.delete(name);
            } else bumpSplit(name, r);
            if (field) bumpSplit(SELF, r);
            // `a = sb` (or `a = this`): one object, two names.
            const rr = unwrap(rp);
            if (ix.size[rr] === 1 && keyOf(rr) !== null) {
              const other = keyOf(rr)!;
              const g = alias.get(other) ?? new Set([other]);
              g.add(name);
              for (const m of g) alias.set(m, g);
              bump(name, deps.get(other) ?? 0);
            }
            if (first) { const eb = egressOf(rp); if (eb) egressVars.set(name, (egressVars.get(name) ?? 0) | eb); }
          } else {
            const root = rootOf(lp);
            if (root) write(root, r);
          }
        }
        for (const lb of spec.loopBindings ?? []) {
          if (!lb.types.includes(t)) continue;
          const n = ix.nodes[p]!;
          const name = n.childForFieldName(lb.name);
          const vp = posOf(n.childForFieldName(lb.value));
          if (name && identTypes.has(name.type) && vp !== undefined) {
            locals.add(name.text);
            bumpSplit(name.text, split(vp));
          }
        }
        const site = sites.get(p);
        if (site && !site.nonValue && !spec.readOnlyCalls.test(site.name)) {
          // A call may change its receiver and any argument object with what the others hold
          // (`sb.append(p)`, `list.add(p)`, `addWhere(sb, p)`).
          let all = { hard: 0, conds: [] as CondDep[] };
          const parts = [...site.args, ...(site.recv !== undefined ? [site.recv] : [])];
          for (const a of parts) if (a >= 0) { const r = split(a); all = { hard: all.hard | r.hard, conds: [...all.conds, ...r.conds] }; }
          if (all.hard || all.conds.length > 0) {
            // A static call's class (`Register.fromPath(x)`) is no object.
            const isType = site.recvRoot !== undefined && !site.recvSelf && !locals.has(site.recvRoot) && (rt?.typeName.test(site.recvRoot) ?? false)
              && spec.fieldDeclaration(site.recvRoot, ix.nodes[p]!) === null;
            if (site.recvRoot !== undefined && !isType) write({ name: site.recvRoot, self: site.recvSelf }, all);
            for (const a of site.args) {
              if (a < 0 || literalTypes.has(ix.type[a]!)) continue;
              const root = rootOf(a);
              if (root) write(root, all);
            }
          }
        }
        if (site && first) {
          if (spec.egressChecks.test(site.name) || site.cands.some((k) => units[k]!.egress)) egress = true;
          if (withGuards && top && site.recv !== undefined && spec.parseChecks.test(site.name) && site.args.length > 0 && guarded(p)) {
            // `Integer.parseInt(t)` / `Kind.valueOf(t)` (throws outside its set).
            const recvText = ix.nodes[site.recv]!.text;
            const d = paramOf(site.args[0]!);
            if (d && spec.parseReceivers.test(recvText)) guard(d, "allowlist");
            else if (d && spec.enumReceiver.test(recvText)) {
              const type = recvText.replace(/^.*\./, "");
              if (localEnums.has(type)) guard(d, "allowlist");
              else for (let i = 0; i < MAX_PARAMS; i++) if (d & bit(i)) enumGuards.push({ param: i, type });
            }
          }
          if (withGuards && top && site.statement && guarded(p)) {
            site.args.forEach((a, j) => {
              if (a < 0) return;
              // The parameter itself delegates every kind; a value DERIVED from it (`probe(uri)`,
              // the same host) only an egress check — an allow-list vets that value, not the parameter.
              let d = paramOf(a);
              let only: GuardKind[] | undefined;
              if (!d) { d = depsOf(a); only = ["egress"]; }
              if (!d) return;
              const local = guardFor(site, j);
              for (const k of local) if (!only || only.includes(k)) guard(d, k);
              const pending = site.cands.length === 0 ? openRefFor(site, j) : site.cands.some((k) => units[k]!.via.length > 0 || units[k]!.enumGuards.length > 0) ? localRef(site, j) : null;
              if (local.size === 0 && pending) {
                for (let i = 0; i < MAX_PARAMS; i++) {
                  if (!(d & bit(i)) || via.filter((v) => v.param === i).length >= MAX_VIA) continue;
                  if (via.some((v) => v.param === i && v.via.name === pending.name && v.via.argIndex === j && v.via.recvType === pending.recvType)) continue;
                  via.push({ param: i, via: pending, ...(only ? { kinds: only } : {}) });
                }
              }
            });
          }
        }
        if (!top) continue;
        if (has(spec.returnTypes, p)) {
          const v = posOf(ix.nodes[p]!.namedChildren[0]);
          if (v !== undefined && !checkedReturn(p, v)) {
            const r = split(v);
            if ((ret | r.hard) !== ret) changed = true;
            ret |= r.hard;
            const next = capConds([...retVia, ...r.conds], (b) => { ret |= b; });
            if (next.length !== retVia.length) changed = true;
            retVia = next;
          }
        } else if (first && withGuards && has(spec.ifTypes, p) && guarded(p)) {
          for (const c of ifChecks(p, spec.throwTypes)) guard(paramOf(c.pos), c.kind);
          // An egress check as the condition of an if whose failure branch throws
          // (`if (!violations.isEmpty()) throw`, `if (addr.isLoopbackAddress()) throw`).
          const n = ix.nodes[p]!;
          const cond = posOf(n.childForFieldName(spec.ifFields.condition));
          const cons = posOf(n.childForFieldName(spec.ifFields.consequence));
          const alt = posOf(n.childForFieldName(spec.ifFields.alternative));
          if (cond !== undefined && ((cons !== undefined && exits(cons, spec.throwTypes)) || (alt !== undefined && exits(alt, spec.throwTypes))))
            egressBits.push(egressIn(cond));
        }
      }
      if (!changed) break;
    }
    /**
     * Parameters the egress checks under `e` examine: the receiver of an address check
     * (`addr.isLoopbackAddress()`), the arguments of a local function that performs one
     * (`syntacticViolations(uri)`) — what is CHECKED, not what the result holds.
     */
    function egressOf(e: number): number {
      let out = 0;
      const stop = e + ix.size[e]!;
      for (let q = e; q < stop; q++) {
        const s = sites.get(q);
        if (!s) continue;
        if (spec.egressChecks.test(s.name) && s.recv !== undefined) out |= depsOf(s.recv);
        else if (s.cands.some((k) => units[k]!.egress)) for (const a of s.args) if (a >= 0) out |= depsOf(a);
      }
      return out;
    }
    /** Parameters an egress check in the condition at `c` vets (a check call on them, or a value one produced). */
    function egressIn(c: number): number {
      let out = egressOf(c);
      const stop = c + ix.size[c]!;
      for (let q = c; q < stop; q++) if (ix.size[q] === 1 && identTypes.has(ix.type[q]!)) out |= egressVars.get(ix.leafText[q]!) ?? 0;
      return out;
    }
    if (lookupClean) u.retLookup = ret;
    else {
      u.ret = ret;
      // A parameter that also reaches the result unconditionally needs no conditional entry.
      u.retVia = retVia.flatMap((c) => {
        const out: { param: number; via: CallRef }[] = [];
        for (let i = 0; i < MAX_PARAMS; i++) if ((c.bits & bit(i)) && !(ret & bit(i))) out.push({ param: i, via: c.via });
        return out;
      });
    }
    if (!withGuards) return;
    const retGuards = new Map<number, Set<GuardKind>>();
    for (const [kind, bits] of retChecked) {
      for (let i = 0; i < MAX_PARAMS; i++) if (bits & bit(i)) { const k = retGuards.get(i) ?? new Set<GuardKind>(); k.add(kind); retGuards.set(i, k); }
    }
    u.retGuards = retGuards;
    for (const b of egressBits) guard(b, "egress");
    u.guards = guards;
    u.enumGuards = enumGuards;
    u.via = via;
    u.egress = egress;
  };
  /** A delegated guard's handle: an open call, or a local one whose callee delegates further. */
  const openRefFor = (site: CallSite, index: number): CallRef | null => openRef(site, index);
  const localRef = (site: CallSite, index: number): CallRef | null => {
    const cls = site.cands.length > 0 ? units[site.cands[0]!]!.className : undefined;
    return cls === undefined ? null : { name: site.name, argIndex: index, ...(site.argCount !== undefined ? { argCount: site.argCount } : {}), recvType: cls };
  };

  // Helpers usually follow their callers: walking the units bottom-up settles most files in one round.
  const order = [...units].reverse();
  const anyLookup = [...sites.values()].some((s) => s.lookup);
  const rounds = Math.max(1, opts.rounds ?? DEFAULT_SUMMARY_ROUNDS);
  const sig = (u: Unit) => `${u.ret}:${u.retLookup}:${[...u.retGuards].map(([k, v]) => k + [...v].join()).join()}:${u.retVia.length}:${u.egress}:${u.via.length}:${u.enumGuards.length}:${[...u.guards].map(([k, v]) => k + [...v].join()).join()}`;
  for (let r = 0; r < rounds; r++) {
    const before = units.map(sig);
    for (const u of order) {
      if (!u.body) continue;
      // Nothing can reach the result of a unit without parameters; nothing to guard either.
      if (u.params.size === 0) { u.ret = 0; u.retLookup = 0; u.retVia = []; summarizeEgressOnly(u); continue; }
      summarize(u, false, true);
      // The lookup-clean variant differs only where the unit reads a store (or calls a
      // local unit that does) on the way to a returned value.
      if (anyLookup && needsLookupPass(u)) summarize(u, true, false);
      else u.retLookup = u.ret;
    }
    if (units.every((u, i) => sig(u) === before[i])) break;
  }
  settled = true;
  const scopeMemo = new Map<number, number>();
  function needsLookupPass(u: Unit): boolean {
    if (u.ret === 0 && u.retVia.length === 0) return false;
    for (const p of eventsOf(u)) {
      const site = sites.get(p);
      if (site && (site.lookup || site.cands.some((k) => units[k]!.retLookup !== units[k]!.ret))) return true;
    }
    return false;
  }
  /** A parameterless unit still matters as an egress producer (`classify()` reads a field). */
  function summarizeEgressOnly(u: Unit): void {
    for (const p of eventsOf(u)) {
      const s = sites.get(p);
      if (s && (spec.egressChecks.test(s.name) || s.cands.some((k) => units[k]!.egress))) { u.egress = true; return; }
    }
  }

  const callables: CallableFact[] = units.map((u) => ({
    names: u.names, startIndex: u.node.startIndex,
    ...(u.className ? { className: u.className } : {}),
    ...(u.arity ? { paramCount: u.arity.paramCount, ...(u.arity.varargs ? { varargs: true } : {}) } : {}),
    ...(u.body ? { ret: u.ret, retLookup: u.retLookup } : {}),
    ...(u.body && u.retVia.length > 0 ? { retVia: u.retVia } : {}),
    ...(u.body && u.retGuards.size > 0 ? { retGuards: [...u.retGuards].map(([param, kinds]) => ({ param, kinds: [...kinds] })) } : {}),
    ...(u.guards.size > 0 || u.enumGuards.length > 0 ? {
      guards: [
        ...[...u.guards].map(([param, kinds]) => ({ param, kinds: [...kinds] })),
        ...u.enumGuards.map((g) => ({ param: g.param, kinds: ["allowlist" as GuardKind], enumType: g.type })),
      ],
    } : {}),
    ...(u.via.length > 0 ? { guardVia: u.via } : {}),
  }));

  return {
    callables, sites, argOf, ifGuards,
    argClean: (argPos, lookupClean) => {
      const a = argOf.get(argPos);
      return a !== undefined && cleanFor(a.site, a.index, lookupClean);
    },
    argConditional: (argPos, lookupClean) => {
      const a = argOf.get(argPos);
      return a !== undefined && condFor(a.site, a.index, lookupClean);
    },
    resultGuard: (argPos, lookupClean) => {
      const a = argOf.get(argPos);
      return a === undefined ? null : resultGuardFor(a.site, a.index, lookupClean);
    },
    lookupVerdict,
    localGuard: guardFor,
    isLocal: (site) => site.cands.length > 0,
    scopeEnd: (site) => {
      let e = scopeMemo.get(site.pos);
      if (e === undefined) scopeMemo.set(site.pos, (e = site.statement ? blockEnd(parent[site.pos]!) : -1));
      return e;
    },
    hasVia,
    recvType: recvTypeOf,
    resolvable,
  };
}
