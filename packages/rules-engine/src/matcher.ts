import { selectChild, walk, type TsNode } from "./ast.js";
import { metavarName, ELLIPSIS, MV_PREFIX, type CompiledPattern, type OmittableChildren } from "./pattern.js";

/** Whitespace-collapsed text, used for both metavariable-repeat equality and
 * (via runner.ts) spec §5.1 fingerprint context normalization. */
export const norm = (s: string) => s.replace(/\s+/g, "");

/**
 * True (and returns the captured name) when `n` is a metavariable sentinel
 * leaf. Simplest form: a leaf whose text is a metavariable sentinel. A
 * pattern node is language-neutral here — no node.type checks — so this
 * relies purely on `metavarName` (from pattern.ts) recognizing the sentinel
 * text produced by `substituteMetavars`.
 */
function isMetavar(n: TsNode): string | null {
  if (n.namedChildCount !== 0) return null;
  // A LEAF literal holding only a quoted sentinel (a go struct tag `$TAG`) is a
  // metavariable too: the grammar demands a literal there, so the pattern
  // could not otherwise leave the slot open.
  const q = /^(["'`])(.*)\1$/s.exec(n.text);
  return metavarName(q ? q[2]! : n.text);
}

/**
 * Node types that wrap ONE call argument in the grammar the PATTERN was
 * compiled for (`LanguageSupport.argWrapperTypes`, carried on
 * {@link CompiledPattern}). Undefined/empty for every flat grammar, which is
 * what makes the unwrap below unreachable there.
 */
export type ArgWrapperTypes = readonly string[] | undefined;

/**
 * True when the PATTERN child `p` is the ellipsis ("zero or more remaining
 * children"), in either of the two shapes a grammar can give it:
 *
 *   - FLAT grammars (js/ts, python, java, go, php): the sentinel is a leaf
 *     child of the argument list itself. This is the original test, and it is
 *     evaluated FIRST and identically, so nothing about those grammars
 *     changes.
 *   - WRAPPING grammars: each argument gets its own wrapper node, so the
 *     sentinel parses one level down, inside it. A wrapper whose SOLE named
 *     content is the sentinel IS the ellipsis; a wrapper holding anything
 *     else is an ordinary argument and falls through to a normal match.
 *
 * `wrappers` is executor-declared data (see `argWrapperTypes` in
 * languages/types.ts): no node type is named here, so the per-language
 * no-hardcoding invariant holds.
 */
function isEllipsis(p: TsNode, wrappers: ArgWrapperTypes): boolean {
  if (p.namedChildCount === 0) return p.text === ELLIPSIS;
  if (!wrappers?.includes(p.type)) return false;
  if (p.namedChildCount !== 1) return false;
  // Wrappers may nest (kotlin `@...`: annotation > user_type > sentinel).
  return isEllipsis(p.namedChildren[0], wrappers);
}

/**
 * Source node types the matcher skips (the executor's `commentTypes`,
 * carried on {@link CompiledPattern}): comments are named children tree-sitter
 * can place inside any list. Undefined = nothing skipped.
 */
export type SkipTypes = readonly string[] | undefined;

/**
 * Optional veto on a set of captures (the rule's `constraints`, checked by
 * the caller). Consulted where the matcher CHOOSES — at a split between two
 * ellipses — so a split whose bindings a constraint rejects is abandoned and
 * the next one tried: `{..., $N: $V, ...}` + a constraint on N finds the
 * property the constraint wants, not just the first. Sound because the
 * captures it sees are final for every metavariable already bound, and an
 * unbound one passes a constraint vacuously.
 */
export type Accept = ((captures: Map<string, TsNode>) => boolean) | undefined;

/**
 * Executor-declared source-type aliases (`LanguageSupport.nodeTypeAliases`,
 * carried on {@link CompiledPattern}): a SOURCE node whose type is a key here
 * is compared as the mapped type. For a construct a pattern cannot be written
 * as (a java field is only legal inside a class body) whose shape is the same
 * as one it can (the local declaration).
 */
export type TypeAliases = Readonly<Record<string, string>> | undefined;

/** Executor-declared node types whose operator is an anonymous token (see
 * `LanguageSupport.operatorNodeTypes`). */
export type OperatorTypes = readonly string[] | undefined;

/**
 * Executor-declared children a pattern may leave out (`LanguageSupport.omittableChildren`,
 * carried on {@link CompiledPattern}). Undefined = every named child must match.
 */
export type Omittable = OmittableChildren | undefined;

/** Everything a match consults besides the two trees, fixed for one call. */
interface Ctx { wrappers: ArgWrapperTypes; skip: SkipTypes; accept: Accept; aliases: TypeAliases; ops: OperatorTypes; omit?: Omittable }

/** The texts of a node's anonymous (unnamed) children, in order. */
function anonymousTokens(n: TsNode): string[] {
  const out: string[] = [];
  for (let i = 0; i < n.childCount; i++) {
    const c = n.child(i);
    if (c && !c.isNamed()) out.push(c.text);
  }
  return out;
}

function sourceChildren(n: TsNode, skip: SkipTypes): TsNode[] {
  const nc = n.namedChildren;
  if (!skip?.length || !nc.some((c) => skip.includes(c.type))) return nc;
  return nc.filter((c) => !skip.includes(c.type));
}

/**
 * The source children `n` is compared on: comments skipped, and every child the
 * pattern node `p` may omit (an executor-declared `omittableChildren` position
 * that `p` itself leaves empty) dropped.
 */
function comparedChildren(p: TsNode, n: TsNode, ctx: Ctx): TsNode[] {
  const nc = sourceChildren(n, ctx.skip);
  const drop = omittedIds(p, n, ctx.omit);
  return drop ? nc.filter((c) => !drop.has(c.id)) : nc;
}

/** Ids of the children of `n` the pattern node `p` may omit, or null when none. */
function omittedIds(p: TsNode, n: TsNode, omit: Omittable): Set<number> | null {
  if (!omit?.length) return null;
  let drop: Set<number> | null = null;
  for (const o of omit) {
    if (o.ifEllipsis || !o.types.includes(p.type) || selectChild(p, o.field)) continue;
    const c = selectChild(n, o.field);
    if (c) (drop ??= new Set()).add(c.id);
  }
  return drop;
}

/**
 * The named children of `n` a match of `cp` at `n` compares at its ROOT, or null
 * when the match left none out — always null for an executor that declares no
 * `omittableChildren`. A whole-match taint sink inspects only these: a child the
 * pattern did not describe (a call's trailing block) is not the sink's data.
 */
export function rootComparedChildren(cp: CompiledPattern, n: TsNode): TsNode[] | null {
  const drop = omittedIds(cp.root, n, cp.omittableChildren);
  return drop ? n.namedChildren.filter((c) => !drop.has(c.id)) : null;
}

/**
 * The pattern children `p` is compared on: all of them, except a child at an
 * `ifEllipsis` omittable position that holds ONLY an ellipsis when the source
 * node `n` has no child there (`Thread.new(...)` against `Thread.new { }`).
 */
function patternChildren(p: TsNode, n: TsNode, ctx: Ctx): TsNode[] {
  const pc = p.namedChildren;
  if (!ctx.omit?.length) return pc;
  let drop: Set<number> | null = null;
  for (const o of ctx.omit) {
    if (!o.ifEllipsis || !o.types.includes(p.type)) continue;
    const c = selectChild(p, o.field);
    if (!c || c.namedChildCount !== 1 || !isEllipsis(c.namedChildren[0], ctx.wrappers) || selectChild(n, o.field)) continue;
    (drop ??= new Set()).add(c.id);
  }
  return drop ? pc.filter((c) => !drop!.has(c.id)) : pc;
}

function matchNode(p: TsNode, n: TsNode, captures: Map<string, TsNode>, ctx: Ctx): boolean {
  const mv = isMetavar(p);
  if (mv) {
    // A quoted metavariable binds only a literal of the same kind.
    if (!p.text.startsWith(MV_PREFIX) && p.type !== n.type) return false;
    const prev = captures.get(mv);
    if (prev) return norm(prev.text) === norm(n.text);
    captures.set(mv, n);
    return true;
  }
  if (p.type !== (ctx.aliases?.[n.type] ?? n.type)) return false;
  // Operators are anonymous tokens, invisible to the named-children walk below,
  // so `$A == $B` would match `$A + $B`. Grammars expose a binary node's
  // operator as its `operator` FIELD (a tree-sitter convention, not a node
  // type): when the pattern node has one, the source node's must be the same.
  // (A grammar with no such field returns undefined rather than null.)
  const po = p.childForFieldName("operator");
  if (po) {
    const no = n.childForFieldName("operator");
    if (!no || no.text !== po.text) return false;
  }
  if (ctx.ops?.includes(p.type)) {
    const pt = anonymousTokens(p), nt = anonymousTokens(n);
    if (pt.length !== nt.length || pt.some((t, i) => t !== nt[i])) return false;
  }
  const pc = p.namedChildren;
  if (pc.length === 0) {
    // An empty pattern node (`{}`) also matches a same-type node whose only
    // named children are comments (`{ // no-op }`).
    if (n.namedChildCount > 0 && ctx.skip && sourceChildren(n, ctx.skip).length === 0) return true;
    return norm(p.text) === norm(n.text);
  }
  return matchList(patternChildren(p, n, ctx), 0, comparedChildren(p, n, ctx), 0, captures, ctx);
}

/**
 * Ellipsis-aware match of pattern children `pc[pi..]` against node children
 * `nc[ni..]`. An ellipsis matches ZERO OR MORE children, consumed WHOLE — in a
 * wrapping grammar that means their wrappers too, which is why nothing has to
 * be unwrapped on the source side.
 *
 * The LAST ellipsis of a list is anchored: it skips exactly to what the rest
 * of the pattern needs (the original, single-ellipsis behaviour, unchanged).
 * An ellipsis with ANOTHER ellipsis after it (`f(..., k=v, ...)`) cannot be
 * anchored, so it tries every split in order, each on a scratch copy of the
 * captures — an abandoned split's captures never leak into the next — and a
 * split the `accept` predicate rejects is abandoned too.
 */
function matchList(
  pc: TsNode[], pi: number, nc: TsNode[], ni: number, captures: Map<string, TsNode>, ctx: Ctx,
): boolean {
  while (pi < pc.length) {
    const pchild = pc[pi];
    if (isEllipsis(pchild, ctx.wrappers)) {
      let laterEllipsis = false, need = 0;
      for (let k = pi + 1; k < pc.length; k++) {
        if (isEllipsis(pc[k], ctx.wrappers)) laterEllipsis = true;
        else need++;
      }
      if (nc.length - ni < need) return false;
      if (!laterEllipsis) {
        ni = nc.length - need;
        pi++;
        continue;
      }
      for (let start = ni; start <= nc.length - need; start++) {
        const trial = new Map(captures);
        if (matchList(pc, pi + 1, nc, start, trial, ctx) && (!ctx.accept || ctx.accept(trial))) {
          for (const [k, v] of trial) captures.set(k, v);
          return true;
        }
      }
      return false;
    }
    if (ni >= nc.length) return false;
    if (!matchNode(pchild, nc[ni], captures, ctx)) return false;
    pi++; ni++;
  }
  return ni === nc.length;
}

export interface Match { node: TsNode; captures: Map<string, TsNode> }

/**
 * `wrappers` / `skip` / `aliases` / `omit` are the compiled pattern's
 * `argWrapperTypes` / `commentTypes` / `typeAliases` / `omittableChildren` (pattern.ts resolves
 * them once, from the executor, at compile time, so nothing has to look a
 * language up per node); `accept` is the caller's constraint veto. Omitting
 * any of them gives the behaviour before that option existed.
 */
export function matchesAt(
  pattern: TsNode, node: TsNode, wrappers?: ArgWrapperTypes, skip?: SkipTypes, accept?: Accept,
  aliases?: TypeAliases, ops?: OperatorTypes, omit?: Omittable,
): Map<string, TsNode> | null {
  const captures = new Map<string, TsNode>();
  return matchNode(pattern, node, captures, { wrappers, skip, accept, aliases, ops, omit }) ? captures : null;
}

/**
 * Matches a compiled pattern at `node` with every executor option the pattern
 * carries. `bound` pre-binds metavariables (a context operator re-using the
 * outer match's `$P` must bind the same text); `accept` is the constraint veto.
 */
export function matchesWith(
  cp: CompiledPattern, node: TsNode,
  opts: { accept?: Accept; bound?: ReadonlyMap<string, TsNode> } = {},
): Map<string, TsNode> | null {
  const captures = new Map<string, TsNode>(opts.bound ?? []);
  const ctx: Ctx = {
    wrappers: cp.argWrapperTypes, skip: cp.commentTypes, accept: opts.accept,
    aliases: cp.typeAliases, ops: cp.operatorTypes, omit: cp.omittableChildren,
  };
  return matchNode(cp.root, node, captures, ctx) ? captures : null;
}

export function findMatches(
  pattern: TsNode, scope: TsNode, wrappers?: ArgWrapperTypes, skip?: SkipTypes, accept?: Accept,
  aliases?: TypeAliases, ops?: OperatorTypes, omit?: Omittable,
): Match[] {
  const out: Match[] = [];
  walk(scope, (n) => {
    const captures = matchesAt(pattern, n, wrappers, skip, accept, aliases, ops, omit);
    if (captures) out.push({ node: n, captures });
  });
  return out;
}
