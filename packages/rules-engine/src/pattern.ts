import { ParserPool, type LanguageId } from "@scanx-sec/parser";
import type { TsNode } from "./ast.js";
import { getLanguageSupport } from "./languages/index.js";
import type { LanguageSupport, PatternWrapper, WrappedPattern } from "./languages/types.js";

/** Executor-declared children a pattern may omit (`LanguageSupport.omittableChildren`). */
export type OmittableChildren = NonNullable<LanguageSupport["omittableChildren"]>;

/** `$NAME` (uppercase) -> `__SCANX_MV_NAME__`. */
export const MV_PREFIX = "__SCANX_MV_";
/** standalone `...` argument -> `__SCANX_ELLIPSIS__`. */
export const ELLIPSIS = "__SCANX_ELLIPSIS__";

/**
 * Rewrites pattern syntax into sentinel identifiers so the pattern text parses
 * as ordinary source in the target grammar: `$NAME` metavariables become
 * `__SCANX_MV_NAME__` identifiers, and a standalone `...` (ellipsis) argument
 * becomes an `__SCANX_ELLIPSIS__` identifier.
 */
export function substituteMetavars(pattern: string, keepSigil?: string): string {
  return pattern
    .replace(/\$([A-Z][A-Z0-9_]*)/g, (_, name: string) => `${name === keepSigil ? "$" : ""}${MV_PREFIX}${name}__`)
    // Also as a `{...}` / `[...]` element (composite literals, arrays, object
    // literals) and as a decorator slot (`@...`); a spread (`...x`) is followed
    // by its operand and never matches.
    .replace(/(^|[\s,([{@])\.\.\.(?=[\s,;)\]}]|$)/g, (_, pre: string) => `${pre}${ELLIPSIS}`);
}

/** `"__SCANX_MV_DATA__"` -> `"DATA"`; not a metavariable sentinel -> null. */
export function metavarName(text: string): string | null {
  if (!text.startsWith(MV_PREFIX) || !text.endsWith("__")) return null;
  return text.slice(MV_PREFIX.length, -2) || null;
}

/**
 * Tree-sitter ROOT/wrapper node names shared as structural conventions across
 * grammars (program/module/expression_statement/source_file/compilation_unit/
 * parenthesized_expression) — not per-language knowledge, so this generic
 * list is not a "no hardcoding" violation. `parenthesized_expression` always
 * has exactly one named child, so the existing single-child unwrap condition
 * below already guards it correctly; it's load-bearing for object-literal
 * sink patterns like `({ $WHERE: $DATA })`, which parse wrapped in parens.
 * This is the one documented cross-grammar allow-list — ratcheted by the
 * guard test in pattern.test.ts, which fails on any new quoted node-type
 * literal added to this file outside this exact set. If a future grammar
 * needs a custom wrapper unwrapped that isn't one of these generic
 * tree-sitter conventions, promote it into that language's LanguageSupport
 * instead of growing this set.
 */
const WRAPPERS = new Set([
  "program",
  "module",
  "expression_statement",
  "source_file",
  "compilation_unit",
  "parenthesized_expression",
]);

/**
 * Parses `source` through a declaration wrapper; null (tree released) when it
 * does not parse cleanly or does not round-trip, so the caller falls through.
 */
async function compileWrapped(
  pool: ParserPool, lang: LanguageId, source: string, w: PatternWrapper,
): Promise<{ root: TsNode; source: string; holdTree: { delete(): void } } | null> {
  let wrapped: WrappedPattern;
  try {
    wrapped = w.wrap(source);
  } catch {
    return null;
  }
  const tree = await pool.parse(lang, wrapped.source);
  if (!tree) return null;
  let inner: TsNode | null = null;
  if (!hasError(tree.rootNode)) {
    try {
      inner = w.unwrap(tree.rootNode, wrapped.patternStart, wrapped.patternEnd);
    } catch {
      inner = null;
    }
  }
  if (!inner) {
    tree.delete();
    return null;
  }
  return { root: inner, source, holdTree: tree };
}

/** True if `n` or any named descendant is an ERROR node or a MISSING node. */
function hasError(n: TsNode): boolean {
  if (n.type === "ERROR" || n.isMissing()) return true;
  return n.namedChildren.some(hasError);
}

export interface CompiledPattern {
  root: TsNode; // pattern AST root (unwrapped)
  source: string; // sentinel-substituted text the root was parsed from
  /**
   * The executor's `argWrapperTypes` for the language this was compiled for
   * (undefined for a flat grammar, and for a language with no executor).
   * Resolved ONCE here rather than per matched node, and carried on the
   * compiled pattern so every `matchesAt`/`findMatches` caller that already
   * holds a `CompiledPattern` can pass it straight through — see the
   * ellipsis handling in matcher.ts.
   */
  argWrapperTypes?: readonly string[];
  /** The executor's `commentTypes` (source children the matcher skips); see matcher.ts. */
  commentTypes?: readonly string[];
  /** The executor's `nodeTypeAliases`; see matcher.ts. */
  typeAliases?: Readonly<Record<string, string>>;
  /** The executor's `operatorNodeTypes`; see matcher.ts. */
  operatorTypes?: readonly string[];
  /** The executor's `omittableChildren`; see matcher.ts. */
  omittableChildren?: OmittableChildren;
  // The Tree object, held so root stays valid (WASM lifetime). Typed just
  // enough for RuleEngine.dispose() to delete it; kept otherwise opaque.
  holdTree: { delete(): void };
}

/**
 * Compiles a rule pattern into a tree-sitter AST root, ready for structural
 * matching. Returns null when the (sentinel-substituted) pattern text does
 * not parse cleanly in `lang` — the caller lint-warns in that case.
 *
 * COMPILATION-UNIT WRAPPING. Some grammars cannot parse a bare snippet the way
 * the identical code parses inside a real file, and recover with a node type
 * that can never match anything. Such a language's executor supplies a
 * `patternWrapper` (see its doc comment for why, and for which grammars need
 * it) and this delegates EVERY part of the workaround to it — the wrapper
 * text, the span the pattern occupies inside it, and the descent back to the
 * pattern's own root. Nothing language-specific is decided here: a language
 * with no `patternWrapper` (the default) takes the original path below,
 * unchanged.
 */
export async function compilePattern(
  pool: ParserPool,
  lang: LanguageId,
  pattern: string,
): Promise<CompiledPattern | null> {
  const plain = rejectFusedSentinels(await compileSource(pool, lang, substituteMetavars(pattern)), lang);
  if (plain || !getLanguageSupport(lang)?.metavarSigilRetry) return plain;
  // A metavariable in a variable-only position (an assignment target) does not
  // parse as a bare sentinel: retry with the sigil kept on one metavariable at
  // a time, so it parses as a variable whose name is the sentinel.
  for (const name of new Set([...pattern.matchAll(/\$([A-Z][A-Z0-9_]*)/g)].map((m) => m[1]!))) {
    const hit = rejectFusedSentinels(await compileSource(pool, lang, substituteMetavars(pattern, name)), lang);
    if (hit) return hit;
  }
  return null;
}

/**
 * A metavariable sentinel that the grammar FUSED into a larger name leaf is
 * not a metavariable: the matcher compares that leaf's text literally, so the
 * pattern would silently match nothing. A sigiled variable is the case in
 * point: `@$Q` lexes as ONE variable leaf `@__SCANX_MV_Q__`. Such a pattern is
 * reported uncompilable (null), exactly like one that does not parse, never
 * kept as a wrong root. "Name leaf" is the executor's `identifierNodeTypes`;
 * a language without an executor is unchanged.
 */
function rejectFusedSentinels(compiled: CompiledPattern | null, lang: LanguageId): CompiledPattern | null {
  if (!compiled) return null;
  const nameTypes = new Set(getLanguageSupport(lang)?.identifierNodeTypes ?? []);
  if (nameTypes.size === 0 || !compiled.source.includes(MV_PREFIX)) return compiled;
  const fused = (n: TsNode): boolean => {
    if (n.namedChildCount === 0)
      return nameTypes.has(n.type) && n.text.includes(MV_PREFIX) && metavarName(n.text) === null;
    return n.namedChildren.some(fused);
  };
  if (!fused(compiled.root)) return compiled;
  compiled.holdTree.delete();
  return null;
}

async function compileSource(
  pool: ParserPool,
  lang: LanguageId,
  source: string,
): Promise<CompiledPattern | null> {
  const support = getLanguageSupport(lang);
  const argWrapperTypes = support?.argWrapperTypes;
  const commentTypes = support?.commentTypes;
  const typeAliases = support?.nodeTypeAliases;
  const operatorTypes = support?.operatorNodeTypes;
  const omittableChildren = support?.omittableChildren;
  const carried = { argWrapperTypes, commentTypes, typeAliases, operatorTypes, omittableChildren };
  const trimmed = source.trim();
  for (const dw of support?.declarationWrappers ?? []) {
    if (!dw.when.test(trimmed)) continue;
    const hit = await compileWrapped(pool, lang, source, dw);
    if (hit) return { ...hit, ...carried };
  }
  const wrapper = support?.patternWrapper;
  let wrapped: WrappedPattern | undefined;
  if (wrapper) {
    // Contractually pure (see PatternWrapper), but a rule pattern is untrusted
    // input: a broken executor must cost this one pattern, not the scan.
    try {
      wrapped = wrapper.wrap(source);
    } catch {
      return null;
    }
  }
  const tree = await pool.parse(lang, wrapped?.source ?? source);
  if (!tree) return null;
  if (hasError(tree.rootNode)) {
    tree.delete();
    return null;
  }
  if (wrapped) {
    // The executor owns the descent AND the span it descends to; a pattern
    // that does not round-trip is reported as uncompilable rather than as a
    // silently wrong root. The catch is what stops a throwing unwrap from
    // leaking the WASM tree.
    let inner: TsNode | null = null;
    try {
      inner = wrapper!.unwrap(tree.rootNode, wrapped.patternStart, wrapped.patternEnd);
    } catch {
      inner = null;
    }
    if (!inner) {
      tree.delete();
      return null;
    }
    return { root: inner, source, ...carried, holdTree: tree };
  }
  let root: TsNode = tree.rootNode;
  while (WRAPPERS.has(root.type) && root.namedChildCount === 1) {
    root = root.namedChildren[0];
  }
  return { root, source, ...carried, holdTree: tree };
}
