import Parser from "web-tree-sitter";
import type { TraceStep } from "@scanx-sec/core";
import type { LanguageId } from "@scanx-sec/parser";
import { getLanguageSupport } from "./languages/index.js";
// TYPE-ONLY (erased at emit), the mirror of the type-only import types.ts
// already takes from this module: a value import either way would close a
// module cycle.
import type { ChildSelector, HandlerParamSourceSpec, SelectorPath } from "./languages/types.js";

export type TsNode = Parser.SyntaxNode;

/**
 * The one child of `n` an executor's {@link ChildSelector} names, or null when
 * the node has no such child.
 *
 * GENERIC AND DATA-DRIVEN: the three resolution strategies (field name, first
 * named child of a type, named-child position) are structural tree-sitter
 * operations; WHICH field/type/index to use is supplied entirely by the
 * executor, so no grammar fact enters this module. A negative `namedIndex`
 * counts from the end, exactly as `Array.prototype.at` does — see
 * {@link ChildSelector} for why a grammar with an optional LEADING child
 * needs that.
 *
 * Null is a normal result, not an error: the taint walk skips an assignment
 * spec whose side does not resolve (a declaration with no initializer), which
 * is what keeps `var x;` from clearing an existing taint on `x`.
 */
export function selectChild(n: TsNode, sel: ChildSelector): TsNode | null {
  // Narrowed by "is it an object", not by the primitive's own name: the
  // no-hardcoding ratchet (ast.test.ts) forbids that quoted word in this file
  // because it is also a grammar node type. Same narrowing either way.
  // `?? null` is load-bearing, not defensive noise: web-tree-sitter returns
  // null for a field a node simply lacks, but UNDEFINED for a field name the
  // grammar does not define at all (verified on tree-sitter-kotlin, which
  // defines none). Both mean "no such child" to every caller, and normalising
  // here keeps this function's declared return type honest.
  if (typeof sel !== "object") return n.childForFieldName(sel) ?? null;
  if ("childType" in sel) return n.namedChildren.find((c) => c.type === sel.childType) ?? null;
  return n.namedChildren.at(sel.namedIndex) ?? null;
}

/**
 * The descendant of `n` an executor's {@link SelectorPath} names, or null when
 * the path misses at any step.
 *
 * A BARE selector delegates to {@link selectChild} unchanged, which is what
 * makes widening the executor contract behaviourally free for every executor
 * that addresses a direct child (all of them but kotlin). An ARRAY folds
 * `selectChild` over the path, each selector resolving against the child the
 * previous one produced — the only way to reach a grammar's nested argument
 * list (see {@link SelectorPath} for the kotlin shape that forced it).
 *
 * NULL-PROPAGATING, AND AN EMPTY PATH IS A MISS. The loop stops at the first
 * step that resolves to nothing, so a caller cannot receive a partially
 * descended node; and `[]` returns null rather than `n`, because a path that
 * names no child has not found one — handing back the input would give a caller
 * the call node where it asked for the argument list. Pure; never throws.
 */
export function selectPath(n: TsNode, path: SelectorPath): TsNode | null {
  if (!Array.isArray(path)) return selectChild(n, path);
  let cur: TsNode | null = null;
  for (const sel of path) {
    const next = selectChild(cur ?? n, sel);
    if (!next) return null;
    cur = next;
  }
  return cur;
}

/**
 * The innermost node of one of `scopeTypes` strictly between `outer` and its
 * descendant `inner`, or null when there is none (`inner` a direct child, or
 * not under `outer` at all). This is how an {@link AssignmentSpec} whose PATH
 * lhs reaches into a nested function node (ruby block parameters, reached from
 * the call) is told apart from an ordinary assignment: its target binds in
 * that nested scope. Generic: the scope types are the executor's. Pure.
 */
export function nestedScopeOf(outer: TsNode, inner: TsNode, scopeTypes: ReadonlySet<string>): TsNode | null {
  for (let cur = inner.parent; cur; cur = cur.parent) {
    if (cur.id === outer.id) return null;
    if (scopeTypes.has(cur.type)) {
      // innermost found; it only counts if `outer` is above it
      for (let up = cur.parent; up; up = up.parent) if (up.id === outer.id) return cur;
      return null;
    }
  }
  return null;
}

/** Longest snippet a {@link traceStep} carries before it is elided. */
const MAX_SNIPPET = 120;

/** Depth-first, all named nodes (pre-order: parent before children). */
export function walk(node: TsNode, visit: (n: TsNode) => void): void {
  visit(node);
  for (const c of node.namedChildren) walk(c, visit);
}

/** 1-based start line. */
export function line(node: TsNode): number {
  return node.startPosition.row + 1;
}

/**
 * A PLAIN-DATA trace hop for `node` (text copied and truncated eagerly), so no
 * TraceStep ever keeps a CST node alive past the per-file `tree.delete()`.
 * Shared by the intraprocedural taint engine and the interprocedural fact
 * collector so both produce identically shaped, identically truncated traces.
 */
export function traceStep(file: string, node: TsNode, note: string): TraceStep {
  const text = node.text;
  return {
    file,
    line: line(node),
    snippet: text.length > MAX_SNIPPET ? `${text.slice(0, MAX_SNIPPET - 3)}...` : text,
    note,
  };
}

/**
 * Names BOUND by a binding construct (a destructuring pattern, a parameter),
 * skipping the sub-positions the executor marks as READ context
 * (`patternReadSpecs`): a spec with a `field` excludes only that child's
 * subtree (its siblings still bind — a default-value pattern binds its left
 * and reads its right), a spec without one excludes the node's whole subtree
 * (a computed key, a subscript/attribute target, a type annotation).
 *
 * Without the exclusion an identifier a pattern merely READS would count as
 * bound — and would then be *cleared* by a clean right-hand side, silently
 * killing its taint. Language specifics come only from the executor
 * (`bindingIdentifierTypes`, `patternReadSpecs`); no executor => no names.
 */
export function bindingLeafNames(node: TsNode, lang: LanguageId): string[] {
  const support = getLanguageSupport(lang);
  if (!support) return [];
  const bindTypes = new Set(support.bindingIdentifierTypes);
  const readSpecs = support.patternReadSpecs;
  // An ANNOTATION on a binding construct binds nothing: its own name leaf
  // names a type and its arguments are values, yet in a grammar that gives an
  // annotation's name leaf the SAME node type a parameter name has, a plain
  // descent would bind them. `@RequestParam String q` would then bind
  // `RequestParam` as well as `q`, seeding taint on a phantom name. Declared
  // per executor (`paramAnnotationSpec.annotationNodeTypes`), so no grammar
  // fact enters this module, and absent for every language without the spec.
  const annotationTypes = new Set(support.paramAnnotationSpec?.annotationNodeTypes ?? []);
  const out: string[] = [];
  const collect = (n: TsNode): void => {
    if (annotationTypes.has(n.type)) return;
    for (const spec of readSpecs) {
      if (!spec.types.includes(n.type)) continue;
      if (spec.field === undefined) return; // whole subtree is read context
      const read = n.childForFieldName(spec.field);
      for (const c of n.namedChildren)
        if (!read || c.startIndex !== read.startIndex || c.endIndex !== read.endIndex) collect(c);
      return;
    }
    if (n.namedChildCount === 0) {
      if (bindTypes.has(n.type)) out.push(n.text);
      return;
    }
    for (const c of n.namedChildren) collect(c);
  };
  collect(node);
  return out;
}

/**
 * Every name this function unit can be CALLED by, for the interprocedural
 * name index (Task 7): the unit's own "name" field, plus — when the unit's
 * parent is an assignment-shaped node (executor `assignmentSpecs`) and the
 * unit *is* that node's right-hand side — the LAST identifier leaf of the
 * left-hand side. That covers `function f() {}`, `const f = () => {}`,
 * `this.getById = function () {}` and `exports.f = ...` without naming a
 * single grammar node type here. Deduplicated; may be empty (a truly
 * anonymous callback, or the file root).
 *
 * "name" is a tree-sitter FIELD name (not a node type), the same cross-grammar
 * convention {@link enclosingFunctionName} relies on — EXCEPT for a grammar
 * that assigns no fields at all, which declares its own reach via the
 * executor's optional `unitNameSelector`. That fallback is consulted only when
 * the field yields nothing, and only when the executor supplies it, so a
 * grammar that follows the convention is untouched; see the field's own doc
 * comment for why this must not be a generic "first identifier child" guess.
 */
export function unitNames(unit: TsNode, lang: LanguageId): string[] {
  const support = getLanguageSupport(lang);
  const names: string[] = [];
  const declared = support?.unitNameSelector;
  const own =
    unit.childForFieldName("name")?.text ??
    // The FILE ROOT is itself a unit (functionUnits pushes it last), and the
    // declared selector is a positional/by-type reach with no notion of
    // "declaration" — against the root it can bind an unrelated bare leading
    // identifier (kotlin: a top-level `foo` statement before any class), naming
    // the whole file. That flow-less-but-named unit then enters the linker's
    // byName index (summary.ts) and can turn a real single-candidate call into
    // a 2-candidate ambiguity, silently dropping the link. Structural guard,
    // no grammar fact: never consult the selector for the root.
    (declared === undefined || unit.parent === null ? undefined : selectPath(unit, declared)?.text);
  if (own) names.push(own);
  const parent = unit.parent;
  if (support && parent) {
    const identTypes = new Set(support.identifierNodeTypes);
    const scopeTypes = new Set(support.functionNodeTypes);
    for (const spec of support.assignmentSpecs) {
      if (!spec.types.includes(parent.type)) continue;
      const rhs = selectPath(parent, spec.rhs);
      if (!rhs || rhs.startIndex !== unit.startIndex || rhs.endIndex !== unit.endIndex) continue;
      const lhs = selectPath(parent, spec.lhs);
      if (!lhs) continue;
      // A nested-scope target (a block parameter) names a local of that scope, not this unit.
      if (Array.isArray(spec.lhs) && nestedScopeOf(parent, lhs, scopeTypes)) continue;
      const leaves: string[] = [];
      walk(lhs, (n) => {
        if (n.namedChildCount === 0 && identTypes.has(n.type)) leaves.push(n.text);
      });
      const last = leaves[leaves.length - 1];
      if (last) names.push(last);
    }
  }
  return [...new Set(names)];
}

/**
 * The names each parameter of `unit` binds, paired with that parameter's
 * POSITIONAL index in the executor's `paramsField` child. A destructured
 * parameter binds several names to one index (`function f({ a, b })` => a:0,
 * b:0); identifiers in read positions (default values, type annotations) are
 * excluded, see {@link bindingLeafNames}.
 *
 * Empty when the language has no executor, or when the unit's `paramsField`
 * path resolves to nothing — which includes the file root and, in the TS grammar, a
 * single-parameter arrow written without parentheses (`x => f(x)` puts its
 * parameter in a different, singular field). That gap is a v1 FALSE NEGATIVE
 * for summaries of such arrows; closing it needs a second field in the
 * executor contract.
 */
export function paramBindings(unit: TsNode, lang: LanguageId): { name: string; paramIndex: number }[] {
  const support = getLanguageSupport(lang);
  if (!support) return [];
  const params = selectPath(unit, support.paramsField);
  if (!params) return [];
  const out: { name: string; paramIndex: number }[] = [];
  params.namedChildren.forEach((child, paramIndex) => {
    for (const name of bindingLeafNames(child, lang))
      if (!out.some((b) => b.name === name && b.paramIndex === paramIndex)) out.push({ name, paramIndex });
  });
  return out;
}

/** A function unit's arity (FP tuning R6): its parameter count, and whether the last one is variadic. */
export interface UnitArity { paramCount: number; varargs: boolean }

/**
 * `unit`'s arity per the executor's `arity` spec, or null when unknown: no spec,
 * no parameter list (the file root), or a parameter of a type the spec does not
 * name (comments are skipped).
 */
export function unitArity(unit: TsNode, lang: LanguageId): UnitArity | null {
  const support = getLanguageSupport(lang);
  const spec = support?.arity;
  if (!support || !spec) return null;
  const params = selectPath(unit, support.paramsField);
  if (!params) return null;
  const comments = support.commentTypes ?? [];
  let paramCount = 0, varargs = false;
  for (const c of params.namedChildren) {
    if (comments.includes(c.type)) continue;
    if (!spec.paramTypes.includes(c.type)) return null;
    paramCount++;
    if (spec.varargsParamTypes.includes(c.type)) varargs = true;
  }
  return { paramCount, varargs };
}

/** One parameter of a function unit that carries at least one annotation. */
export interface AnnotatedParam {
  /** positional index among the parameter list's named children, as {@link paramBindings} counts */
  paramIndex: number;
  /** the parameter node itself — the trace anchor for a seeded flow */
  node: TsNode;
  /** bare annotation names this parameter carries, document order, duplicates kept */
  annotations: string[];
  /** names this parameter binds ({@link bindingLeafNames}, annotations excluded) */
  names: string[];
}

/**
 * Every annotated parameter of `unit`, for `{ param-annotation: N }` taint
 * sources (schema.ts). Empty for a language whose executor declares no
 * {@link import("./languages/types.js").ParamAnnotationSpec}, for a unit whose
 * `paramsField` path resolves to nothing (the file root), and for a parameter
 * list where nothing is annotated — three normal outcomes, never an error.
 *
 * SCOPE IS ONE PARAMETER'S SUBTREE, which is the whole reason a method-level
 * annotation cannot seed a parameter: in every grammar that has them, a
 * declaration's own annotations hang off the DECLARATION, a sibling of its
 * parameter list, so they are simply not reachable from here. No node type or
 * field name is named in this module to achieve that — see
 * {@link import("./languages/types.js").ParamAnnotationSpec} for the
 * over-approximation this does accept (an annotation nested inside another
 * annotation's arguments).
 */
export function annotatedParams(unit: TsNode, lang: LanguageId): AnnotatedParam[] {
  const support = getLanguageSupport(lang);
  const spec = support?.paramAnnotationSpec;
  if (!support || !spec) return [];
  const params = selectPath(unit, support.paramsField);
  if (!params) return [];
  const annotationTypes = new Set(spec.annotationNodeTypes);
  const out: AnnotatedParam[] = [];
  params.namedChildren.forEach((child, paramIndex) => {
    const annotations: string[] = [];
    walk(child, (n) => {
      if (!annotationTypes.has(n.type)) return;
      // The executor's selector, never a guess: an annotation's argument list
      // can itself contain an identifier (`@PathVariable(value = "id")`).
      const name = selectPath(n, spec.nameSelector);
      if (name) annotations.push(name.text);
    });
    if (annotations.length === 0) return;
    out.push({ paramIndex, node: child, annotations, names: bindingLeafNames(child, lang) });
  });
  return out;
}

/** A parameter's declared type, normalised: generics, `?`, `[]`, whitespace and qualifiers stripped. */
const normaliseType = (text: string): string => text.replace(/<[\s\S]*>/, "").replace(/[?\[\]\s]/g, "").replace(/^.*\./, "");

/**
 * Whether parameter `param`'s declared type is one the executor's
 * `handlerParamSources.excludeTypes` names (a typed scalar, an injected object), or
 * a container of such elements (`List<Short>`, see `elementTypes`). An unknown or
 * absent type is never excluded.
 */
function hasExcludedType(param: TsNode, spec: HandlerParamSourceSpec): boolean {
  const typeNode = selectPath(param, spec.typeSelector);
  const type = normaliseType(typeNode?.text ?? "");
  if (type === "") return false;
  if (spec.payloadTypeText?.test(typeNode?.text ?? "")) return false;
  if (spec.excludeTypes.test(type)) return true;
  const elements = typeNode && spec.elementTypes ? spec.elementTypes(typeNode) : null;
  return elements !== null && elements.length > 0 && elements.every((e) => {
    const t = normaliseType(e);
    return t !== "" && spec.excludeTypes.test(t);
  });
}

/**
 * FP tuning: the normalised declared type of a request-bound parameter when it could
 * be a project enumeration (a plain type name the executor's `textTypes` does not
 * rule out), else null.
 */
export function possibleEnumParamType(param: TsNode, lang: LanguageId): string | null {
  const spec = getLanguageSupport(lang)?.handlerParamSources;
  if (!spec?.textTypes) return null;
  const typeNode = selectPath(param, spec.typeSelector);
  if (!typeNode || (spec.plainType !== undefined && !spec.plainType.test(typeNode.text))) return null;
  const type = normaliseType(typeNode.text);
  return type === "" || spec.textTypes.test(type) || spec.excludeTypes.test(type) ? null : type;
}

/**
 * FP tuning R1: whether a parameter of `lang` is declared with a typed-scalar type
 * (or a container of them) per the executor's `handlerParamSources` — such a
 * parameter cannot carry an injection payload. False without an executor spec.
 */
export function isScalarTypedParam(param: TsNode, lang: LanguageId): boolean {
  const spec = getLanguageSupport(lang)?.handlerParamSources;
  return spec !== undefined && hasExcludedType(param, spec);
}

/** A parameter a framework binds from the request (see HandlerParamSourceSpec). */
export interface BoundParam { node: TsNode; names: string[] }

/** The request-bound parameters of a route handler `unit`, per the executor's spec; [] without one. */
/**
 * `bindingOnly`: a function the route model does not know as a handler contributes only its
 * parameters that carry one of the executor's `bindingAnnotations`.
 */
export function boundHandlerParams(unit: TsNode, lang: LanguageId, bindingOnly = false): BoundParam[] {
  const support = getLanguageSupport(lang);
  const spec = support?.handlerParamSources;
  if (!support || !spec) return [];
  if (bindingOnly && !spec.bindingAnnotations?.length) return [];
  const params = selectPath(unit, support.paramsField);
  if (!params) return [];
  const paramTypes = new Set(spec.paramTypes), annTypes = new Set(spec.annotationTypes);
  const preceding = new Set(spec.precedingAnnotationTypes ?? []);
  const namesIn = (n: TsNode): string[] => {
    const out: string[] = [];
    walk(n, (x) => {
      if (!annTypes.has(x.type)) return;
      const text = (selectPath(x, spec.annotationName) ?? x).text;
      out.push(text.replace(/^@/, "").replace(/\([\s\S]*$/, "").trim().replace(/^.*\./, ""));
    });
    return out;
  };
  const out: BoundParam[] = [];
  let pending: string[] = [];
  for (const child of params.namedChildren) {
    if (preceding.has(child.type)) { pending = namesIn(child); continue; }
    if (!paramTypes.has(child.type)) { pending = []; continue; }
    const annotations = [...pending, ...namesIn(child)];
    pending = [];
    if (annotations.some((a) => spec.excludeAnnotations.includes(a))) continue;
    if (bindingOnly && !annotations.some((a) => spec.bindingAnnotations!.includes(a))) continue;
    const typeText = selectPath(child, spec.typeSelector)?.text ?? "";
    if (spec.excludeTypeText?.test(typeText)) continue;
    if (hasExcludedType(child, spec)) continue;
    const def = spec.defaultSelector ? selectPath(child, spec.defaultSelector)?.text : undefined;
    if (def !== undefined && spec.excludeDefaults?.test(def)) continue;
    const names = bindingLeafNames(child, lang).filter((n) => !spec.excludeNames?.test(n));
    if (names.length > 0) out.push({ node: child, names });
  }
  return out;
}

/** All function-ish nodes (per the language's executor) plus the root itself last. */
export function functionUnits(root: TsNode, lang: LanguageId): TsNode[] {
  const types = new Set(getLanguageSupport(lang)?.functionNodeTypes ?? []);
  const units: TsNode[] = [];
  walk(root, (n) => {
    if (types.has(n.type)) units.push(n);
  });
  units.push(root);
  return units;
}

/**
 * A tree flattened ONCE into {@link walk} order (pre-order, named nodes only),
 * with the handful of per-node facts a repeated walk re-reads copied into
 * parallel plain arrays.
 *
 * WHY IT EXISTS. Every property read on a web-tree-sitter node unmarshals that
 * node across the WASM boundary, and the taint engine walks each function unit
 * once per rule — units NEST, so an outer unit re-walks every inner one, and
 * an expression search re-walks its own subtree again. Reading `type` /
 * `startIndex` / a leaf's `text` out of an array instead makes every repeat
 * walk a plain array scan, and the CST is touched exactly once per file.
 *
 * TWO INVARIANTS CALLERS RELY ON, both free consequences of pre-order:
 *   - position order IS document order, so "the first node under `X` for which
 *     P holds" is the first matching position in `[p, p + size[p])` — exactly
 *     what a {@link walk} + first-hit search returns;
 *   - a subtree is a CONTIGUOUS slice: the node at position `p` owns positions
 *     `p` through `p + size[p] - 1`, so re-walking a nested unit is a loop over
 *     a range rather than another descent into the CST.
 * `start` is therefore non-decreasing across positions, which is what makes the
 * range lookups below binary-searchable.
 */
export interface NodeIndex {
  /** the nodes themselves, pre-order — position `i` throughout */
  nodes: TsNode[];
  start: Int32Array;
  end: Int32Array;
  /** subtree size in positions, including the node itself */
  size: Int32Array;
  type: string[];
  /** a LEAF's text (no named children), else null — the only per-node text the taint walk reads */
  leafText: (string | null)[];
  /** positions of the leaves, ascending: the search space for "tainted name used here" */
  leafPos: Int32Array;
  /** `node.id` -> position, so a node obtained elsewhere can rejoin the index */
  pos: Map<number, number>;
}

/** Flattens `root` into a {@link NodeIndex}. One CST descent, nothing cached
 * across files: every node it holds dies with the tree its caller deletes. */
export function buildNodeIndex(root: TsNode): NodeIndex {
  const nodes: TsNode[] = [];
  const type: string[] = [];
  const leafText: (string | null)[] = [];
  const starts: number[] = [];
  const ends: number[] = [];
  const sizes: number[] = [];
  const leaves: number[] = [];
  const pos = new Map<number, number>();
  const visit = (n: TsNode): void => {
    const p = nodes.length;
    nodes.push(n);
    type.push(n.type);
    starts.push(n.startIndex);
    ends.push(n.endIndex);
    sizes.push(0);
    pos.set(n.id, p);
    const children = n.namedChildren;
    if (children.length === 0) {
      leafText.push(n.text);
      leaves.push(p);
    } else {
      leafText.push(null);
      for (const c of children) visit(c);
    }
    sizes[p] = nodes.length - p;
  };
  visit(root);
  return {
    nodes,
    start: Int32Array.from(starts),
    end: Int32Array.from(ends),
    size: Int32Array.from(sizes),
    type,
    leafText,
    leafPos: Int32Array.from(leaves),
    pos,
  };
}

/** Smallest `k` with `positions[k] >= value`, by binary search over an
 * ascending list of index positions. `positions.length` when there is none. */
export function lowerBoundPos(positions: ArrayLike<number>, value: number): number {
  let lo = 0, hi = positions.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (positions[mid]! < value) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Smallest position `i` with `ix.start[i] >= byte` (`strict`), or with
 * `ix.start[i] > byte` (`!strict`). `ix.start` is non-decreasing in pre-order. */
function boundByStart(ix: NodeIndex, byte: number, strict: boolean): number {
  let lo = 0, hi = ix.start.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const before = strict ? ix.start[mid]! < byte : ix.start[mid]! <= byte;
    if (before) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * The half-open range of index positions covering `expr`'s subtree, i.e. the
 * nodes a `walk(expr, ...)` would visit.
 *
 * `exact` is the normal case: `expr` is a named node of this tree, so it has a
 * position and owns the contiguous slice `[p, p + size[p])` — membership is a
 * position comparison and needs no byte arithmetic.
 *
 * WHY NOT JUST COMPARE BYTE RANGES. "start inside expr and end inside expr"
 * identifies the subtree for every node with a non-empty extent, but tree
 * sitter also produces ZERO-WIDTH nodes (a MISSING node inserted during error
 * recovery). Two zero-width nodes at the same offset are mutually containing by
 * byte range while being unrelated in the tree, so the byte test can claim a
 * node that is not under `expr` at all. Positions cannot lie.
 *
 * `exact: false` is the fallback for an `expr` that is NOT a named node — an
 * executor field may name an unnamed child. Such a node has no position, but
 * its named descendants are still a contiguous run: every position whose start
 * lies within its byte range. The caller must additionally check `end`, which
 * is what excludes an ancestor that shares `expr`'s start. The zero-width
 * ambiguity above survives in this branch alone, and only for an unnamed,
 * zero-width field child.
 */
export function subtreeRange(ix: NodeIndex, expr: TsNode): { from: number; to: number; exact: boolean } {
  const p = ix.pos.get(expr.id);
  if (p !== undefined) return { from: p, to: p + ix.size[p]!, exact: true };
  return {
    from: boundByStart(ix, expr.startIndex, true),
    to: boundByStart(ix, expr.endIndex, false),
    exact: false,
  };
}

/** The function units of an indexed tree, in {@link functionUnits} order
 * (document order, root last) — as index POSITIONS, so a caller can re-walk a
 * unit as an array range. */
export function functionUnitPositions(ix: NodeIndex, lang: LanguageId): number[] {
  const types = new Set(getLanguageSupport(lang)?.functionNodeTypes ?? []);
  const out: number[] = [];
  for (let i = 0; i < ix.type.length; i++) if (types.has(ix.type[i]!)) out.push(i);
  out.push(0); // the root itself is a unit, and comes last — see functionUnits
  return out;
}

/**
 * Nearest ancestor function's name (identifier child / "name" field), else
 * "(top-level)". Consults getLanguageSupport(lang); a null executor => the
 * loop never matches, so this returns "(top-level)".
 */
export function enclosingFunctionName(node: TsNode, lang: LanguageId): string {
  const support = getLanguageSupport(lang);
  const types = new Set(support?.functionNodeTypes ?? []);
  const identifierTypes = new Set(support?.identifierNodeTypes ?? []);
  for (let cur = node.parent; cur; cur = cur.parent) {
    if (!types.has(cur.type)) continue;
    // "name" is a tree-sitter FIELD name (not a node type), a convention shared
    // by every grammar currently supported; if a future language breaks this
    // convention, promote name resolution into that language's LanguageSupport.
    const name =
      cur.childForFieldName("name")?.text ??
      cur.namedChildren.find((c) => identifierTypes.has(c.type))?.text;
    if (name) return name;
    // anonymous fn assigned to a variable: use the declarator name if present
    const p = cur.parent;
    const declName = p?.childForFieldName?.("name")?.text;
    return declName ?? "(anonymous)";
  }
  return "(top-level)";
}

/**
 * FP tuning (linker receiver narrowing): the simple name of the type a method
 * call's RECEIVER is declared as, per the executor's `receiverTypes`, or null when
 * unknown. A receiverless or `this` call is the enclosing class; a plain name is
 * its declared type (local, parameter, field), or itself when it names a type (a
 * static call); `this.f` is the field's declared type, and a dotted name ending in
 * a type name (`a.b.Catalog`) is that type.
 */
export function callReceiverType(call: TsNode, lang: LanguageId): string | null {
  const support = getLanguageSupport(lang);
  const spec = support?.receiverTypes;
  if (!spec || !spec.callTypes.includes(call.type)) return null;
  const recv = call.childForFieldName(spec.receiverField);
  if (!recv || spec.selfTypes.includes(recv.type)) return spec.enclosingClass(call);
  if (spec.nameTypes.includes(recv.type))
    return spec.declaredType(recv.text, call) ?? (spec.typeName.test(recv.text) ? recv.text : null);
  if ((support.memberAccessTypes ?? []).includes(recv.type)) {
    const obj = recv.namedChildren[0];
    const field = recv.namedChildren[recv.namedChildCount - 1];
    if (!obj || !field || !spec.nameTypes.includes(field.type)) return null;
    if (spec.selfTypes.includes(obj.type)) return spec.declaredType(field.text, call);
    // A qualified type name: every segment a plain name, the last one type-shaped.
    let names = true;
    walk(obj, (n) => { if (n.namedChildCount === 0 && !spec.nameTypes.includes(n.type)) names = false; });
    if (names && spec.typeName.test(field.text) && spec.declaredType(obj.text.split(".")[0] ?? "", call) === null) return field.text;
  }
  return null;
}
