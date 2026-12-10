import type { LanguageId } from "@scanx-sec/parser";
import type { FileFacts } from "./summary.js";
import { arityTakes, type CallableFact, type CallCond, type CallRef, type GuardKind } from "./callsum.js";

/**
 * The cross-file half of call summaries (FP tuning R4a / R5 / G1): decides the
 * CONDITIONS a file's taint walk could not (callsum.ts / taint.ts), from every
 * file's {@link CallableFact}s, once all files have reported.
 *
 *   - a RETURN condition is CUT when the call resolves, exactly, to functions whose
 *     returned value does not depend on that argument — or depends on it only through
 *     returns of a value the function checked first, with kinds the rule accepts;
 *   - an ENUM condition (a request-bound parameter's declared type) is CUT when every
 *     project type of that name is an enumeration: the framework binds a constant;
 *   - a GUARD condition is CUT when the call resolves to functions that each guard
 *     that argument with a kind the rule accepts — directly, or by delegating it to
 *     another call that does (followed across files, cycles ending unguarded).
 *
 * RESOLUTION IS STRICT. A call resolves only through its receiver's declared type
 * (`recvType`, a project type — this, a field, a local, a parameter, a static call):
 * name, arity, then the type's hierarchy; bodyless declarations (an interface
 * method) stand aside for the bodies that implement them. A call on a library or
 * unknown receiver, or one that resolves to nothing with a body, is NEVER cut: an
 * unresolved condition keeps today's conservative answer.
 *
 * A taint is the disjunction of its alternatives; it is dropped only when EVERY
 * alternative has a cut condition.
 *
 * Language specifics: none (plain data); enforced by summary.test.ts.
 */

/** Per language: every project type's direct supertypes and direct subtypes (simple names). */
export interface TypeHierarchy { bases: Map<string, Set<string>>; subs: Map<string, Set<string>> }

/** The project type hierarchy, per language, from the files' class tables. */
export function classHierarchy(facts: Iterable<FileFacts>): Map<LanguageId, TypeHierarchy> {
  const out = new Map<LanguageId, TypeHierarchy>();
  for (const f of facts) {
    if (!f.classes || f.classes.length === 0) continue;
    let h = out.get(f.lang);
    if (!h) out.set(f.lang, (h = { bases: new Map(), subs: new Map() }));
    for (const c of f.classes) {
      const b = h.bases.get(c.name) ?? new Set<string>();
      h.bases.set(c.name, b);
      for (const base of c.bases) {
        b.add(base);
        const s = h.subs.get(base) ?? new Set<string>();
        s.add(c.name);
        h.subs.set(base, s);
      }
    }
  }
  return out;
}

/** `type`, its supertypes and its subtypes: every class a call on a `type` receiver can reach. */
function reachableTypes(h: TypeHierarchy, type: string): Set<string> {
  const out = new Set<string>([type]);
  for (const edges of [h.bases, h.subs]) {
    const todo = [type];
    while (todo.length > 0) {
      for (const n of edges.get(todo.pop()!) ?? []) if (!out.has(n)) { out.add(n); todo.push(n); }
    }
  }
  return out;
}

/**
 * The candidates a call on a receiver of `recvType` can reach — those declared in
 * that type, its supertypes or its subtypes. A type the project does not declare
 * (a library type, or one the executor misread) narrows nothing (null). A project
 * type none of whose hierarchy declares the method reaches no project code (the
 * method is inherited from a library): empty.
 */
export function narrowByReceiver<T extends { className?: string }>(
  candidates: readonly T[], h: TypeHierarchy | undefined, recvType: string,
): T[] | null {
  if (!h || !h.bases.has(recvType)) return null;
  let types = reachMemo.get(h)?.get(recvType);
  if (!types) {
    types = reachableTypes(h, recvType);
    let m = reachMemo.get(h);
    if (!m) reachMemo.set(h, (m = new Map()));
    m.set(recvType, types);
  }
  // A member of an anonymous class (no class name) may implement any type: it stays.
  return candidates.filter((c) => c.className === undefined || types!.has(c.className));
}
const reachMemo = new WeakMap<TypeHierarchy, Map<string, Set<string>>>();

/** Decides conditions against a project's call summaries. */
export interface CallIndex {
  /** Whether condition `c` (made in a file of `lang`) is cut. */
  cut(c: CallCond, lang: LanguageId): boolean;
  /** Whether a conditional taint still holds: absent conditions, or some alternative with none cut. */
  holds(alts: readonly (readonly CallCond[])[] | undefined, lang: LanguageId): boolean;
}

const MAX_PARAMS = 30;

export function buildCallIndex(facts: Iterable<FileFacts>): CallIndex {
  const list = [...facts];
  const byName = new Map<string, CallableFact[]>();
  const langOf = new Map<string, LanguageId>();
  for (const f of list) {
    langOf.set(f.file, f.lang);
    for (const c of f.callables ?? []) {
      for (const n of new Set(c.names)) {
        const key = `${f.lang}\u0000${n}`;
        const at = byName.get(key);
        if (at) at.push(c);
        else byName.set(key, [c]);
      }
    }
  }
  const hierarchy = classHierarchy(list);
  // Per language and simple name: whether each declaration of it is an enumeration.
  const enums = new Map<string, boolean[]>();
  for (const f of list) for (const c of f.classes ?? []) {
    const key = `${f.lang}\u0000${c.name}`;
    const at = enums.get(key);
    if (at) at.push(c.enum === true);
    else enums.set(key, [c.enum === true]);
  }

  /** The bodied functions `ref` reaches, or null when that is not exactly knowable. */
  const resolveMemo = new Map<string, CallableFact[] | null>();
  const resolve = (ref: CallRef, lang: LanguageId): CallableFact[] | null => {
    if (ref.recvType === undefined) return null;
    const key = `${lang}\u0000${ref.name}\u0000${ref.argCount ?? ""}\u0000${ref.recvType}`;
    if (resolveMemo.has(key)) return resolveMemo.get(key)!;
    const named = (byName.get(`${lang}\u0000${ref.name}`) ?? []).filter((c) => arityTakes(c.paramCount, c.varargs, ref.argCount));
    const reach = narrowByReceiver(named, hierarchy.get(lang), ref.recvType);
    const bodied = reach === null ? [] : reach.filter((c) => c.ret !== undefined);
    const out = bodied.length > 0 ? bodied : null;
    resolveMemo.set(key, out);
    return out;
  };
  /** A call's argument index as the callee's parameter index (a variadic tail is its last parameter). */
  const paramFor = (c: CallableFact, index: number): number =>
    c.varargs && c.paramCount !== undefined ? Math.min(index, c.paramCount - 1) : index;
  /** Every project type named `type` is an enumeration. */
  const isEnum = (lang: LanguageId, type: string): boolean => {
    const decls = enums.get(`${lang}\u0000${type}`);
    return decls !== undefined && decls.every((e) => e);
  };

  const isGuard = (c: CallableFact, index: number, kinds: readonly GuardKind[], seen: Set<string>): boolean => {
    const param = paramFor(c, index);
    const key = `${c.file ?? ""}:${c.startIndex}:${param}`;
    if (seen.has(key)) return false;
    const lang = langOf.get(c.file ?? "");
    if (lang === undefined) return false;
    if (c.guards?.some((g) => g.param === param && g.kinds.some((k) => kinds.includes(k)) && (g.enumType === undefined || isEnum(lang, g.enumType)))) return true;
    const next = new Set(seen).add(key);
    return (c.guardVia ?? []).some((v) => {
      if (v.param !== param) return false;
      const k = v.kinds ? kinds.filter((x) => v.kinds!.includes(x)) : kinds;
      return k.length > 0 && guards(v.via, lang, k, next);
    });
  };
  const guards = (ref: CallRef, lang: LanguageId, kinds: readonly GuardKind[], seen: Set<string>): boolean => {
    const cands = resolve(ref, lang);
    return cands !== null && cands.every((c) => isGuard(c, ref.argIndex, kinds, seen));
  };

  /** Whether argument `index` reaches the result of `c`: its hard bit, or an uncut conditional entry. */
  const reaches = (c: CallableFact, argIndex: number, lookup: boolean, kinds: readonly GuardKind[], seen: Set<string>): boolean => {
    const index = paramFor(c, argIndex);
    if (index >= MAX_PARAMS) return true;
    if ((((lookup ? c.retLookup : c.ret) ?? -1) & (1 << index)) !== 0) return true;
    // A return of a checked value: clean only for a rule accepting every kind of check on the way.
    if (c.retGuards?.some((g) => g.param === index && !g.kinds.every((k) => kinds.includes(k)))) return true;
    const entries = (c.retVia ?? []).filter((v) => v.param === index);
    if (entries.length === 0) return false;
    const key = `${c.file ?? ""}:${c.startIndex}:${index}`;
    if (seen.has(key)) return true; // a cycle: conservatively reaching
    const lang = langOf.get(c.file ?? "");
    if (lang === undefined) return true;
    const next = new Set(seen).add(key);
    return entries.some((v) => !retCut(v.via, lang, lookup, kinds, next));
  };
  const retCut = (ref: CallRef, lang: LanguageId, lookup: boolean, kinds: readonly GuardKind[], seen: Set<string>): boolean => {
    const cands = resolve(ref, lang);
    // A stored-data lookup no project body implements (a repository interface, a library
    // store) returns the stored value: cut. One that resolves is judged by its summary.
    if (cands === null) return ref.lookupCall === true;
    return cands.every((x) => !reaches(x, ref.argIndex, lookup, kinds, seen));
  };

  const memo = new Map<string, boolean>();
  const cut = (c: CallCond, lang: LanguageId): boolean => {
    const key = `${lang}\u0000${c.kind}\u0000${c.lookup ? 1 : 0}\u0000${c.ref.lookupCall ? 1 : 0}\u0000${(c.kinds ?? []).join()}\u0000${c.ref.name}\u0000${c.ref.argIndex}\u0000${c.ref.argCount ?? ""}\u0000${c.ref.recvType ?? ""}`;
    const known = memo.get(key);
    if (known !== undefined) return known;
    let out = false;
    if (c.kind === "enum") {
      out = isEnum(lang, c.ref.name);
    } else if (c.kind === "ret") {
      out = retCut(c.ref, lang, c.lookup === true, c.kinds ?? [], new Set());
    } else {
      out = guards(c.ref, lang, c.kinds ?? [], new Set());
    }
    memo.set(key, out);
    return out;
  };
  return {
    cut,
    holds: (alts, lang) => alts === undefined || alts.some((a) => !a.some((c) => cut(c, lang))),
  };
}

/**
 * Drops the intraprocedural findings whose taint was conditional (`FileFacts.conditional`)
 * and whose every alternative has a cut condition. Apply to the per-file findings BEFORE
 * merging the linker's: a cross-file finding at the same sink stands on its own trace.
 */
export function applyCallConditions<T extends { ruleId: string; fingerprint?: string; startLine?: number; endLine?: number }>(
  findings: T[], facts: readonly FileFacts[], index: CallIndex = buildCallIndex(facts),
): T[] {
  const dropped = new Set<string>();
  for (const f of facts) {
    for (const c of f.conditional ?? []) {
      if (!index.holds(c.alts, f.lang)) dropped.add(`${c.ruleId}\u0000${c.fingerprint}\u0000${c.line}\u0000${c.endLine ?? ""}`);
    }
  }
  if (dropped.size === 0) return findings;
  return findings.filter((f) => !dropped.has(`${f.ruleId}\u0000${f.fingerprint}\u0000${f.startLine}\u0000${f.endLine ?? ""}`));
}
