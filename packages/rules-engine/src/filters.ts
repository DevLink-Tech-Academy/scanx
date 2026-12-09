import type { LanguageId } from "@scanx-sec/parser";
import type { ContextOperators, Rule, ValueShape } from "./schema.js";
import type { CompiledPattern } from "./pattern.js";
import { enclosingFunctionName, selectPath, walk, type TsNode } from "./ast.js";
import type { LanguageSupport } from "./languages/types.js";
import { getLanguageSupport } from "./languages/index.js";
import { matchesAt, matchesWith, norm } from "./matcher.js";

/**
 * Minimal shape `passesRuleFilters` needs from `RuleEngine`: compile-and-cache
 * a pattern, and warn at most once per key. Structural (not an import of
 * `RuleEngine` itself) so runner.ts and taint.ts can both depend on this
 * module without a cycle through each other — see Task 4 brief / Task 5
 * ordering note: this file is meant to stay self-contained and side-effect-free.
 */
export interface CompileEngine {
  compiled(lang: LanguageId, pattern: string): Promise<CompiledPattern | null>;
  warnOnce(key: string, msg: string, warn: (msg: string) => void): void;
}

/** A compiled pattern clause paired with its optional compiled `pattern-not`. */
export interface ClausePair {
  cp: CompiledPattern;
  not: CompiledPattern | null;
  /** A taint SINK clause's own context operators (applied to its hits alone); absent when it has none. */
  ops?: ContextOperators;
}

/**
 * `pair.cp` matches `n` and, if present, `pair.not` does NOT also match that
 * same node (spec §4: `pattern-not` vetoes only a same-node match, never a
 * match anywhere else in the tree). Returns the winning captures, or null.
 */
export function clauseMatches(pair: ClausePair, n: TsNode): Map<string, TsNode> | null {
  const captures = matchesAt(pair.cp.root, n, pair.cp.argWrapperTypes, pair.cp.commentTypes, undefined, pair.cp.typeAliases, pair.cp.operatorTypes, pair.cp.omittableChildren);
  if (!captures) return null;
  if (pair.not && matchesAt(pair.not.root, n, pair.not.argWrapperTypes, pair.not.commentTypes, undefined, pair.not.typeAliases, pair.not.operatorTypes, pair.not.omittableChildren) !== null) return null;
  return captures;
}

/**
 * Defensively constructs `new RegExp(source)`. Regex sources are validated at
 * rule-load time (loader.ts), but a `Rule` can also be built by hand
 * (programmatic callers, tests) bypassing that check — an invalid regex
 * reaching runtime must never crash the scan, so this never throws: on a bad
 * pattern it warns once and returns null (caller treats null as "constraint
 * passes").
 */
function safeRegExp(
  source: string, ruleId: string, field: string,
  engine: CompileEngine, warn: (m: string) => void,
): RegExp | null {
  try {
    return new RegExp(source);
  } catch (e) {
    engine.warnOnce(
      `${ruleId}\u0000${field}\u0000${source}`,
      `rule ${ruleId}: ${field} '${source}' is not a valid regular expression — ignored`,
      warn,
    );
    return null;
  }
}

/**
 * Rule-level constraint-operator gate (spec §4, binding):
 *   - `pattern-not` vetoes the match when it matches the SAME node the
 *     pattern matched (not any occurrence elsewhere in the file).
 *   - each `constraints` entry filters on `node`'s captures; a constraint
 *     whose metavar was not captured passes (vacuously true) — that lets one
 *     constraint list serve patterns that only sometimes capture a given
 *     metavar.
 *   - `is-not-literal` fails the match when the capture's node type is one of
 *     the language executor's `literalNodeTypes`. No executor registered for
 *     `lang` => `literalNodeTypes` is unknown => this check always passes
 *     (documented fail-open — never a hardcoded node-type list here).
 *   - `in-function` regex-tests `enclosingFunctionName(node, lang)`.
 *
 * Used by runner.ts's pattern branch and, for taint rules, at the sink match
 * (taint.ts calls this once per sink candidate after the taint walk).
 */
/**
 * The rule's `constraints` alone, synchronously — what the matcher consults
 * (as its `accept` predicate) when it chooses between splits, and what
 * {@link passesRuleFilters} applies to the final captures.
 */
export function constraintsHold(
  engine: CompileEngine,
  rule: Rule,
  lang: LanguageId,
  captures: Map<string, TsNode> | null,
  warn: (msg: string) => void,
): boolean {
  const support = getLanguageSupport(lang);
  const literals = support?.literalNodeTypes ?? null;
  for (const c of rule.constraints ?? []) {
    const cap = captures?.get(c.metavar);
    if (!cap) continue; // un-captured metavar: constraint passes vacuously
    if (c.matches !== undefined) {
      const re = safeRegExp(c.matches, rule.id, `constraints[${c.metavar}].matches`, engine, warn);
      if (re && !re.test(cap.text)) return false;
    }
    if (c["is-not-literal"] && literals !== null && literals.includes(cap.type)) return false;
    if (c["not-shape"] && c["not-shape"].some((s) => hasShape(cap, s, support?.valueShapes))) return false;
    if (c["type-matches"] !== undefined) {
      const re = safeRegExp(c["type-matches"], rule.id, `constraints[${c.metavar}].type-matches`, engine, warn);
      if (re && !re.test(declaredTypeOf(cap, support) ?? cap.text)) return false;
    }
  }
  return true;
}

/** The declared type of the object a capture names (`this` -> its class), per the executor's `receiverTypes`. */
function declaredTypeOf(cap: TsNode, support: LanguageSupport | null | undefined): string | null {
  const rt = support?.receiverTypes;
  if (!rt) return null;
  if (rt.selfTypes.includes(cap.type)) return rt.enclosingClass(cap);
  if (rt.nameTypes.includes(cap.type)) return rt.declaredType(cap.text, cap);
  return null;
}

/** Whether `n` is a value of shape `shape` per the executor's `valueShapes` (absent: never). */
function hasShape(n: TsNode, shape: ValueShape, shapes: LanguageSupport["valueShapes"]): boolean {
  if (shape === "function") return shapes?.function?.includes(n.type) ?? false;
  const obj = shapes?.object;
  if (!obj || !obj.types.includes(n.type)) return false;
  const type = (selectPath(n, obj.typeSelector)?.text ?? "").replace(/<[\s\S]*>/, "").replace(/^.*\./, "").trim();
  return type !== "" && !obj.textTypes.test(type);
}

/** Whether a clause or rule carries any context operator (cheap gate). */
export function hasContextOps(ops: ContextOperators): boolean {
  return ops["pattern-inside"] !== undefined || ops["pattern-not-inside"] !== undefined ||
    ops["function-contains"] !== undefined || ops["function-not-contains"] !== undefined ||
    ops["file-contains"] !== undefined || ops["file-not-contains"] !== undefined;
}

/**
 * The context operators (schema.ts ContextOperators) for one match: `ops` is
 * the rule or the pattern-either entry that carries them, `rule` names it for
 * warnings. Every context pattern is matched with the match's captures
 * pre-bound. A context pattern that does not parse in `lang` is skipped — quietly
 * when it parses in another of the rule's languages (a language-specific
 * entry), with one warning otherwise — so a `pattern-inside` that cannot parse
 * can never hold, and a `-not-` one can never veto.
 */
export async function contextHolds(
  engine: CompileEngine,
  ops: ContextOperators,
  rule: Rule,
  lang: LanguageId,
  node: TsNode,
  captures: Map<string, TsNode> | null,
  warn: (msg: string) => void,
): Promise<boolean> {
  if (!hasContextOps(ops)) return true;
  const fnTypes = new Set(getLanguageSupport(lang)?.functionNodeTypes ?? []);
  let unit: TsNode = node;
  for (let cur = node.parent; cur; cur = cur.parent) {
    unit = cur;
    if (fnTypes.has(cur.type)) break;
  }
  const bound = captures ?? new Map<string, TsNode>();
  const compileAll = async (key: keyof ContextOperators, texts: readonly string[] = ops[key] ?? []) => {
    const out: CompiledPattern[] = [];
    for (const text of texts) {
      const cp = await engine.compiled(lang, text);
      if (cp) { out.push(cp); continue; }
      let elsewhere = false;
      for (const other of rule.languages) {
        if (other !== lang && (await engine.compiled(other, text))) { elsewhere = true; break; }
      }
      if (!elsewhere) engine.warnOnce(`${rule.id}\u0000${key}\u0000${text}`, `rule ${rule.id}: ${key} pattern does not parse as ${lang} — ignored`, warn);
    }
    return out;
  };
  // `constrained`: the rule's constraints also restrict what the enclosing pattern binds
  // (a parameter's type in `pattern-inside`), exactly as they restrict the match itself.
  const anyAncestor = (cps: CompiledPattern[], constrained = false): boolean => {
    for (let cur = node.parent; cur; cur = cur.parent) {
      if (cps.some((cp) => {
        const got = matchesWith(cp, cur!, { bound });
        return got !== null && (!constrained || constraintsHold(engine, rule, lang, got, warn));
      })) return true;
      if (cur === unit) break;
    }
    return false;
  };
  // `constrained`: as for pattern-inside, the rule's constraints restrict what the contained
  // pattern binds (`var $E = $REPO.$M(...)` with a repository-named REPO; Plan 13).
  const anyInUnit = (cps: CompiledPattern[], constrained = false, scope: TsNode = unit): boolean => {
    let found = false;
    walk(scope, (n) => {
      if (found) return;
      found = cps.some((cp) => {
        const got = matchesWith(cp, n, { bound });
        return got !== null && (!constrained || constraintsHold(engine, rule, lang, got, warn));
      });
    });
    return found;
  };
  if (ops["pattern-inside"] && !anyAncestor(await compileAll("pattern-inside"), true)) return false;
  if (ops["pattern-not-inside"] && anyAncestor(await compileAll("pattern-not-inside"))) return false;
  // A function-* pattern whose anchor words are absent from the unit's text cannot match
  // anywhere in it: skipped before the (per-node) walk.
  let unitText: string | undefined;
  const inUnit = (key: "function-contains" | "function-not-contains") =>
    (ops[key] ?? []).filter((t) => anchorsPresent(t, (unitText ??= norm(unit.text))));
  if (ops["function-contains"] && !anyInUnit(await compileAll("function-contains", inUnit("function-contains")), true)) return false;
  if (ops["function-not-contains"] && anyInUnit(await compileAll("function-not-contains", inUnit("function-not-contains")))) return false;
  if (ops["file-contains"] || ops["file-not-contains"]) {
    let file: TsNode = node;
    while (file.parent) file = file.parent;
    // A file-level answer depends only on the file, the patterns and the captures they
    // share with the match: memoized per file, and short-circuited when a pattern's
    // string literal is absent from the file text (a bare-call entry such as `$F($X)`
    // gated on an import would otherwise walk the whole file once per call).
    const fileHolds = async (key: "file-contains" | "file-not-contains", constrained: boolean): Promise<boolean> => {
      const texts = (ops[key] ?? []).filter((t) => literalsPresent(t, file));
      if (texts.length === 0) return false;
      const memo = fileMemo(file);
      const k = `${rule.id}\u0000${lang}\u0000${key}\u0000${texts.join("\u0001")}\u0000${boundKey(texts, bound)}`;
      const hit = memo.answers.get(k);
      if (hit !== undefined) return hit;
      // Binding metavariables only narrows a match, so the nodes a pattern matches
      // unbound (collected once per file) are the only ones worth re-checking bound.
      const cps = await compileAll(key, texts);
      let got = false;
      for (const cp of cps) {
        let cands = memo.candidates.get(cp);
        if (!cands) {
          cands = [];
          walk(file, (n) => { if (matchesWith(cp, n, { bound: new Map() }) !== null) cands!.push(n); });
          memo.candidates.set(cp, cands);
        }
        if (cands.some((n) => {
          const m = matchesWith(cp, n, { bound });
          return m !== null && (!constrained || constraintsHold(engine, rule, lang, m, warn));
        })) { got = true; break; }
      }
      memo.answers.set(k, got);
      return got;
    };
    if (ops["file-contains"] && !(await fileHolds("file-contains", true))) return false;
    if (ops["file-not-contains"] && (await fileHolds("file-not-contains", false))) return false;
  }
  return true;
}

/** Per-file state for file-level context operators, keyed by the parse tree (freed with it). */
interface FileMemo { text: string; answers: Map<string, boolean>; candidates: Map<CompiledPattern, TsNode[]> }
const FILE_MEMO = new WeakMap<object, FileMemo>();

function fileMemo(file: TsNode): FileMemo {
  const key = (file as unknown as { tree?: object }).tree ?? file;
  let memo = FILE_MEMO.get(key);
  if (!memo) { memo = { text: file.text, answers: new Map(), candidates: new Map() }; FILE_MEMO.set(key, memo); }
  return memo;
}

/** The metavariables a pattern text names (`$X`, not `$...`). */
function patternMetavars(source: string): string[] {
  return [...new Set(source.match(/\$[A-Z_][A-Z0-9_]*/g) ?? [])];
}

/** The texts the match binds for the metavariables these patterns share with it. */
function boundKey(texts: readonly string[], bound: Map<string, TsNode>): string {
  const names = new Set(texts.flatMap((t) => patternMetavars(t)));
  return [...names].sort().map((n) => `${n}=${bound.get(n.slice(1))?.text ?? bound.get(n)?.text ?? ""}`).join("\u0001");
}

/** A pattern can only match a file whose text contains each of its string literals' contents. */
const anchorMemo = new Map<string, string[]>();
/**
 * The words of pattern text a match must contain verbatim: identifier-like, not a
 * metavariable (`$X`), four or more characters, and carrying an upper-case letter or
 * an underscore — so never a grammar keyword, whose anonymous token the matcher does
 * not compare. Every other leaf is compared by its text (whitespace aside), so a
 * pattern holding such a word cannot match code that does not.
 */
function anchorWords(source: string): string[] {
  let words = anchorMemo.get(source);
  if (!words) {
    words = [...new Set([...source.matchAll(/(?<![$\w])[A-Za-z_]\w{3,}/g)].map((m) => m[0]).filter((w) => /[A-Z_]/.test(w)))];
    anchorMemo.set(source, words);
  }
  return words;
}
/**
 * Anchor words, and the pattern's plain string-literal contents, all occur in `normText`
 * (the unit's text with whitespace removed — the matcher compares leaves the same way, so
 * a pattern literal `"a; b"` matches source `"a;b"`; review M5).
 */
function anchorsPresent(source: string, normText: string): boolean {
  if (!anchorWords(source).every((w) => normText.includes(w))) return false;
  for (const m of source.matchAll(/"([^"\\$]+)"|'([^'\\$]+)'/g)) {
    const lit = m[1] ?? m[2];
    if (lit && !normText.includes(norm(lit))) return false;
  }
  return true;
}

function literalsPresent(source: string, file: TsNode): boolean {
  const text = fileMemo(file).text;
  for (const m of source.matchAll(/"([^"\\$]+)"|'([^'\\$]+)'/g)) {
    const lit = m[1] ?? m[2];
    if (lit && !text.includes(lit)) return false;
  }
  return true;
}

export async function passesRuleFilters(
  engine: CompileEngine,
  rule: Rule,
  lang: LanguageId,
  node: TsNode,
  captures: Map<string, TsNode> | null,
  warn: (msg: string) => void,
): Promise<boolean> {
  const pn = rule["pattern-not"];
  if (pn) {
    const cp = await engine.compiled(lang, pn);
    if (!cp) engine.warnOnce(`${rule.id}\u0000${pn}`, `rule ${rule.id}: pattern-not does not parse as ${lang} — ignored`, warn);
    else if (matchesAt(cp.root, node, cp.argWrapperTypes, cp.commentTypes, undefined, cp.typeAliases, cp.operatorTypes, cp.omittableChildren)) return false;
  }

  if (!constraintsHold(engine, rule, lang, captures, warn)) return false;

  const inFn = rule["in-function"];
  if (inFn) {
    const re = safeRegExp(inFn, rule.id, "in-function", engine, warn);
    if (re && !re.test(enclosingFunctionName(node, lang))) return false;
  }

  if (!(await contextHolds(engine, rule, rule, lang, node, captures, warn))) return false;

  return true;
}
