import { computeFingerprint, DEFAULT_LINK_FANOUT_MAX, DEFAULT_LINK_RAW_WIDTH_MAX, type Finding, type TraceStep } from "@scanx-sec/core";
import type { LanguageId } from "@scanx-sec/parser";
import type { Rule } from "./schema.js";
import { getLanguageSupport } from "./languages/index.js";
import type { FileFacts, FnSummary } from "./summary.js";
import { groupRef } from "./group.js";
import { buildCallIndex, classHierarchy, narrowByReceiver } from "./callcond.js";

/**
 * Interprocedural PASS 2 (spec §6.3): joins the plain-data facts every file
 * contributed in pass 1 ({@link FileFacts}) into cross-file findings, without
 * any file's CST. A {@link CallArgSeed} is the caller half of a flow ("this
 * call argument is tainted"); an {@link FnSummary} flow is the callee half
 * ("parameter N reaches a sink / another call"). Linking one to the other is
 * purely a name-resolution problem, solved here.
 *
 * FIXED POINT, NO DEPTH CAP. The worklist is seeded from every seed and closed
 * under `to-call` edges. A fact `(ruleId, summary, argIndex)` is visited at
 * most once (the `visited` set), and the fact space is finite because the
 * summaries are, so the loop always terminates — mutual and self recursion
 * included, for free and without an arbitrary depth limit. Tier-2 fan-out (see
 * below) adds candidates, not facts: each linked candidate is closed under its
 * own `visited` key, so the same bound still holds.
 *
 * RESOLUTION IS TWO-TIER, AND ALWAYS SILENT. Resolution is by NAME, the only
 * handle the facts carry, so a name two functions share is genuinely ambiguous.
 * Pass 1 deliberately keeps flow-LESS named summaries so that ambiguity is
 * visible here (two same-named functions count as two candidates even when only
 * one of them has flows).
 *   - TIER 1, exact and preferred: a single candidate, or several narrowed to
 *     exactly one by the caller's own file / its imports. The link is certain
 *     enough that the finding carries no extra marking.
 *   - TIER 2, capped dispatch fan-out: where tier 1 gives up, the candidate set
 *     is linked IN FULL — one interface-typed call with N implementations is
 *     the shape this exists for, and picking none of them loses the flow
 *     entirely. The set fanned over is what narrowing left when it ruled
 *     anything out (2+ survivors), and the raw candidates only for a caller with
 *     no resolved imports; the cap (`fanoutMax`, see {@link LinkOptions}; 0
 *     disables the tier) is measured against the FLOW-BEARING members of that
 *     set, because a bodyless declaration is a name in the index, not a
 *     dispatch target, while `rawWidthMax` bounds its total size. Every finding
 *     so produced is tagged `metadata.dispatch = { candidates: N }`, N being the
 *     full size of the linked set — the honest width of the ambiguity — so a
 *     consumer can rank it below a tier-1 link. Fanning out to a candidate that
 *     has no flows is harmless by construction: it contributes no finding.
 * Beyond the cap, and for a name nothing defines, the call is skipped without a
 * finding and WITHOUT a warning: on a real repo most call names resolve to
 * nothing (library functions, methods on unknown receivers), and warning about
 * them would drown the run in noise. `warn` is therefore accepted for
 * signature parity with the rest of the engine and intentionally unused.
 *
 * NEVER THROWS. Every partial or unexpected record — a rule id no loaded rule
 * carries, a flow missing its sink position, a `to-call` edge missing its
 * callee — is dropped silently.
 *
 * Language specifics come exclusively from the per-language executor
 * (`getLanguageSupport(...).resolveImport`, consulted with the CALLER's
 * language); no grammar node type, language name or file extension is named in
 * this file (enforced by linker.test.ts).
 */

/** One pending "enter this callee through this argument" obligation. */
interface WorkItem {
  ruleId: string;
  /** file whose code performs the call — the resolution scope */
  callerFile: string;
  /** language of `callerFile` — names only resolve within one language */
  callerLang: LanguageId;
  calleeName: string;
  argIndex: number;
  /** FP tuning R6: the call's argument count, when the caller's executor knows it */
  argCount?: number;
  /** FP tuning: the call's receiver type, when the caller's executor knows it */
  recvType?: string;
  /** FP tuning: the call has no receiver: a same-file definition shadows every other */
  receiverless?: true;
  /** source ... call argument, everything that happened before entering */
  trace: TraceStep[];
  /**
   * Widest tier-2 fan-out already crossed on the way to this call (absent: every
   * hop so far was exact). Inherited so that a finding reached THROUGH a fan-out
   * stays tagged even when the later hops resolve exactly.
   */
  dispatch?: number;
}

/** Key of a visited interprocedural fact: one (rule, function, parameter). */
function factKey(ruleId: string, summary: FnSummary, argIndex: number): string {
  return `${ruleId}\u0000${summary.file}:${summary.startIndex}\u0000${argIndex}`;
}

/**
 * Key of the per-rule, PER-LANGUAGE unique-name index.
 *
 * Language is part of the key because the facts carry names and nothing else:
 * a `run` summarized from a Python file and a `run` called from a JavaScript
 * file are one name to this pass, and — being the only candidate — would
 * resolve, producing a cross-language finding that no call could perform. Rule
 * packs deliberately share ids across languages (`extends-sources`), so this
 * is reachable with the shipped packs, not a hypothetical. A caller resolves in
 * ITS OWN language, the same language `resolveImport` is already consulted
 * with.
 */
function nameKey(ruleId: string, lang: LanguageId, name: string): string {
  return `${ruleId}\u0000${lang}\u0000${name}`;
}

/** FP tuning R6: whether `s` can take `argCount` arguments (unknown arity: always). */
function arityAccepts(s: FnSummary, argCount: number): boolean {
  if (s.paramCount === undefined) return true;
  return s.varargs === true ? argCount >= s.paramCount - 1 : argCount === s.paramCount;
}

/** Tunables of the linking pass. Defaults live in `@scanx-sec/core`'s config, the
 * single source of truth; nothing here re-declares a literal. */
export interface LinkOptions {
  /**
   * Cap on the tier-2 dispatch fan-out, once narrowing has failed: the most
   * FLOW-BEARING same-name candidates the linker will link. Flow-less candidates
   * (bodyless declarations) do not count against it and are linked without
   * limit; the full set size, flow-less included, is reported in
   * `metadata.dispatch.candidates`. 0 disables fan-out (the pre-fan-out
   * behavior: ambiguity is silence). Fed by
   * `ScanxConfig.sast.linkFanoutMax`; defaults to `DEFAULT_LINK_FANOUT_MAX`.
   */
  fanoutMax?: number;
  /**
   * Bound on the TOTAL width of a tier-2 fan-out, flow-less candidates
   * included: a surviving set wider than this is skipped even when few of its
   * members bear flows. It is what keeps a common method name (`get`, `run`,
   * `send`) shared by one real flow and a crowd of unrelated helpers from being
   * linked as a guess. 0 removes the bound. Fed by
   * `ScanxConfig.sast.linkRawWidthMax`; defaults to `DEFAULT_LINK_RAW_WIDTH_MAX`.
   */
  rawWidthMax?: number;
}

/**
 * Joins per-file facts into cross-file findings.
 *
 * Resolution of `(callerFile, calleeName, ruleId)`:
 *   - exactly one candidate summary -> link it (tier 1);
 *   - several -> narrow to candidates defined in the caller's own file or in a
 *     file the caller imports (import specifiers are RAW in the facts and are
 *     resolved here, against the full scanned file set, by the caller
 *     language's executor); exactly one survivor -> link it (still tier 1);
 *   - narrowing inconclusive -> link EVERY member of the surviving set (tier 2):
 *     the narrowed set if it still holds 2+; the raw candidates only when the
 *     caller has NO resolved imports at all (a caller whose imports demonstrably
 *     define none of the candidates is evidence against every one of them);
 *     provided its flow-bearing members number `fanoutMax` or fewer AND its
 *     total size is `rawWidthMax` or fewer (0 = unbounded). Each finding is
 *     tagged `dispatch.candidates` with that set's full size;
 *   - a fan-out wider than either bound, or nothing at all -> skip.
 *
 * Tier-1 work always runs first: a work item that fans out (or descends from a
 * fan-out) is deferred until every exact item has been processed, so a fact
 * reachable both exactly and by a guess is closed by the exact path — its
 * finding carries the exact trace and no dispatch tag, whatever the seed order.
 *
 * Findings are fingerprinted EXACTLY as an intraprocedural finding at the same
 * sink would be, so a sink reachable both ways collapses to one finding in the
 * CLI's dedupe stage; the linker additionally dedupes its own output by
 * fingerprint. That dedupe also covers fan-out's one self-collision case — two
 * same-name summaries in ONE file whose sinks share a context — which collapses
 * to a single finding exactly as a sink reached twice always has. Output order
 * is deterministic: seed order, breadth first, candidate order within a fan-out.
 */
export function linkAcrossFiles(
  rules: Rule[], facts: FileFacts[], warn: (m: string) => void, opts: LinkOptions = {},
): Finding[] {
  void warn; // see "ALWAYS SILENT" above: skips are normal, never warned
  const fanoutMax = opts.fanoutMax ?? DEFAULT_LINK_FANOUT_MAX;
  const rawWidthMax = opts.rawWidthMax ?? DEFAULT_LINK_RAW_WIDTH_MAX;

  const ruleById = new Map<string, Rule>();
  for (const r of rules) if (!ruleById.has(r.id)) ruleById.set(r.id, r);

  // First facts win for a repeated file, so resolution is order-deterministic.
  // EVERYTHING below reads `factsByFile.values()` rather than `facts`, so this
  // de-duplication holds end to end. It has to: a file contributed twice would
  // otherwise index every one of its summaries twice, making every name it
  // defines look 2-candidate ambiguous (narrowing keeps both — same file, same
  // imports) and silently dropping every link through that file. Pinned by test.
  const factsByFile = new Map<string, FileFacts>();
  for (const f of facts) if (!factsByFile.has(f.file)) factsByFile.set(f.file, f);
  const allFiles: ReadonlySet<string> = new Set(factsByFile.keys());

  // Per-rule name index: every binding name of every summary, flow-less ones
  // included (they are what makes a shared name detectably ambiguous).
  const byName = new Map<string, FnSummary[]>();
  for (const f of factsByFile.values()) {
    for (const s of f.summaries) {
      const seen = new Set<string>();
      for (const n of s.names) {
        if (n === "" || seen.has(n)) continue;
        seen.add(n);
        const key = nameKey(s.ruleId, f.lang, n);
        const list = byName.get(key);
        if (list) list.push(s);
        else byName.set(key, [s]);
      }
    }
  }

  // Per candidate list and receiver type, the candidates that type's hierarchy reaches (memoized).
  const recvMemo = new WeakMap<readonly FnSummary[], Map<string, FnSummary[] | null>>();
  // Per candidate list: its members by file, with their position in the list (memoized).
  const indexMemo = new WeakMap<readonly FnSummary[], Map<string, { c: FnSummary; i: number }[]>>();
  const fileIndex = (list: readonly FnSummary[]): Map<string, { c: FnSummary; i: number }[]> => {
    let m = indexMemo.get(list);
    if (m) return m;
    m = new Map();
    list.forEach((c, i) => { const at = m!.get(c.file); if (at) at.push({ c, i }); else m!.set(c.file, [{ c, i }]); });
    indexMemo.set(list, m);
    return m;
  };
  const sameFile = (item: WorkItem, list: readonly FnSummary[]): FnSummary[] => (fileIndex(list).get(item.callerFile) ?? []).map((e) => e.c);

  // Arity-compatible subsets of a name's candidates, per argument count (FP tuning R6).
  const byArity = new Map<string, FnSummary[]>();
  const hierarchy = classHierarchy(factsByFile.values());
  // FP tuning R4a / R5: a seed or flow whose taint is conditional holds only while some alternative is uncut.
  const conds = buildCallIndex(factsByFile.values());

  // Import sets are computed once per caller file, on first need.
  const importsCache = new Map<string, ReadonlySet<string>>();
  const resolvedImports = (callerFile: string): ReadonlySet<string> => {
    const cached = importsCache.get(callerFile);
    if (cached) return cached;
    const out = new Set<string>();
    const caller = factsByFile.get(callerFile);
    const support = caller ? getLanguageSupport(caller.lang) : null;
    if (caller && support) {
      for (const spec of caller.importSpecifiers) {
        const target = support.resolveImport(spec, callerFile, allFiles);
        if (target !== null) out.add(target);
      }
    }
    importsCache.set(callerFile, out);
    return out;
  };

  /**
   * How many of these candidates could actually produce a finding. The cap is
   * measured against THIS, not against the raw candidate count: a declaration
   * with no body (an interface method, an abstract method) is summarized
   * flow-LESS and sits in the index purely to make the name detectably
   * ambiguous, so counting it against the cap would price the real
   * implementations out of their own fan-out — one interface plus three
   * implementations is a 3-way dispatch, not a 4-way one.
   */
  const flowBearing = (list: readonly FnSummary[]): number => {
    let n = 0;
    for (const c of list) if (c.flows.length > 0) n++;
    return n;
  };

  /**
   * The callees this call is taken to reach: empty (unresolvable, or a fan-out
   * wider than the cap), one (tier 1 — exact), or a whole candidate set (tier 2
   * — capped dispatch fan-out). A result of length > 1 is therefore exactly
   * "this was a fan-out", which is what tags the findings, and its length is the
   * honest width of the ambiguity that was resolved by linking all of it.
   */
  const resolve = (item: WorkItem): readonly FnSummary[] => {
    const key = nameKey(item.ruleId, item.callerLang, item.calleeName);
    const named = byName.get(key);
    if (!named || named.length === 0) return [];
    // FP tuning R6: a candidate whose arity cannot accept this call is not its callee —
    // dropped before any tiering, so an overload set narrowed to one links exactly.
    let candidates = named;
    if (item.argCount !== undefined) {
      const ak = `${key}\u0000${item.argCount}`;
      let fit = byArity.get(ak);
      if (!fit) byArity.set(ak, (fit = named.filter((c) => arityAccepts(c, item.argCount!))));
      candidates = fit;
    }
    // FP tuning: a receiver of a known project type reaches only that type's hierarchy.
    if (item.recvType !== undefined) {
      let byType = recvMemo.get(candidates);
      if (!byType) recvMemo.set(candidates, (byType = new Map()));
      let narrowed = byType.get(item.recvType);
      if (narrowed === undefined) byType.set(item.recvType, (narrowed = narrowByReceiver(candidates, hierarchy.get(item.callerLang), item.recvType)));
      if (narrowed) candidates = narrowed;
    }
    if (candidates.length === 0) return [];
    if (candidates.length === 1) return candidates;
    // A receiverless call reaches its own (or an outer) class's method when the file declares
    // one: a member shadows any static import of the name.
    if (item.receiverless) {
      const own = sameFile(item, candidates);
      if (own.length > 0) return own;
    }
    const imports = resolvedImports(item.callerFile);
    // The candidates of the caller's own file and of the files it imports, in candidate
    // order — looked up per file (a wide same-name set is indexed once, not re-filtered).
    const byFile = fileIndex(candidates);
    let narrowed: FnSummary[];
    if (imports.size === 0) narrowed = (byFile.get(item.callerFile) ?? []).map((e) => e.c);
    else {
      const hits = [...(byFile.get(item.callerFile) ?? [])];
      for (const f of imports) if (f !== item.callerFile) hits.push(...(byFile.get(f) ?? []));
      narrowed = hits.sort((x, y) => x.i - y.i).map((e) => e.c);
    }
    if (narrowed.length === 1) return narrowed;
    if (fanoutMax <= 0) return []; // tier 2 switched off entirely
    // Tier 2. Narrowing failing to pick ONE does not make what it learned
    // worthless: if it still ruled some candidates out, fan out over the
    // survivors only — linking a file the caller demonstrably never imports
    // would be a false positive this pass already had the evidence to avoid.
    // With 0 survivors, the raw candidate set is the honest answer ONLY for a
    // caller that resolved no imports at all; one that imports things, none of
    // which define the name, has ruled every candidate out.
    let set: readonly FnSummary[];
    if (narrowed.length >= 2) set = narrowed;
    else if (imports.size === 0) set = candidates;
    else return [];
    if (rawWidthMax > 0 && set.length > rawWidthMax) return [];
    return flowBearing(set) <= fanoutMax ? set : [];
  };

  const queue: WorkItem[] = [];
  for (const f of factsByFile.values()) {
    for (const seed of f.seeds) {
      if (!ruleById.has(seed.ruleId)) continue; // no such rule loaded: drop, never throw
      if (!conds.holds(seed.alts, f.lang)) continue; // a guard / clean call of another file cuts it
      queue.push({
        ruleId: seed.ruleId,
        callerFile: seed.file,
        callerLang: f.lang,
        calleeName: seed.calleeName,
        argIndex: seed.argIndex,
        ...(seed.argCount !== undefined ? { argCount: seed.argCount } : {}),
        ...(seed.recvType !== undefined ? { recvType: seed.recvType } : {}),
        ...(seed.receiverless ? { receiverless: true as const } : {}),
        trace: seed.trace,
      });
    }
  }

  const visited = new Set<string>();
  const found = new Map<string, Finding>();

  // Tier-2 work waits here until every exact item has run (see the doc above):
  // an item whose own call fans out, or which descends from a fan-out, is
  // parked on first sight and processed in the second phase.
  const deferred: WorkItem[] = [];

  // Breadth first over growing arrays (no shift): every item is looked at at
  // most twice (once when parked), and `visited` bounds the total number of
  // items by the fact count. Phase 1 drains the exact queue; phase 2 the parked
  // fan-out work, whose onward items are all fan-out descendants themselves.
  const phases: Array<{ list: WorkItem[]; deferring: boolean }> = [
    { list: queue, deferring: true },
    { list: deferred, deferring: false },
  ];
  for (const phase of phases) for (let head = 0; head < phase.list.length; head++) {
    const item = phase.list[head]!;
    const summaries = resolve(item);
    if (summaries.length === 0) continue; // unresolvable or over the cap — normal, silent
    if (phase.deferring && (summaries.length > 1 || item.dispatch !== undefined)) {
      deferred.push(item);
      continue;
    }
    // Look the rule up BEFORE closing any fact: a fact must never be marked
    // visited on a path that then skips it, or a later item that could have
    // processed it would be dropped too. (Seeds are filtered by `ruleById`
    // below, so this cannot miss today — the order is what keeps it safe.)
    const rule = ruleById.get(item.ruleId);
    if (!rule) continue;
    // More than one callee means tier 1 declined and tier 2 fanned out; the
    // count travels with every finding this call site produces. It is the FULL
    // size of the linked set — flow-less declarations included — so a consumer
    // reads the true ambiguity width, not the narrower number the cap is
    // measured against (see `flowBearing`). A width inherited from an earlier
    // hop is kept too (the widest wins): a finding downstream of a fan-out
    // exists only because of that fan-out, however exact the later hops are.
    // (Provenance is per work item, and a fact is closed on FIRST arrival, so a
    // callee already reached exactly is not re-entered via a fan-out path and
    // keeps its untagged finding — the same first-arrival rule as its trace.)
    const candidates = Math.max(item.dispatch ?? 0, summaries.length > 1 ? summaries.length : 0);

    // Each candidate is entered exactly as a single resolution would be: its
    // own `visited` fact (keyed by the callee, so candidates never shadow each
    // other), its own findings, its own onward `to-call` items — so a fan-out
    // that lands on another ambiguous call simply fans out again, still bounded
    // by the cap per call site and by the finite fact space overall.
    for (const summary of summaries) {
      const key = factKey(item.ruleId, summary, item.argIndex);
      if (visited.has(key)) continue; // fact already closed: cycles end here
      visited.add(key);

      for (const flow of summary.flows) {
        if (flow.paramIndex !== item.argIndex) continue;
        if (!conds.holds(flow.alts, factsByFile.get(summary.file)?.lang ?? item.callerLang)) continue;
        const entry = flow.steps[0];
        if (!entry) continue; // a flow with no steps says nothing
        // Splice: what got us here, the hop INTO this function, then what this
        // function does with the parameter.
        const trace: TraceStep[] = [
          ...item.trace,
          { file: summary.file, line: entry.line, snippet: entry.snippet, note: `call ${item.calleeName}` },
          ...flow.steps,
        ];

        if (flow.kind === "to-sink") {
          if (flow.sinkContext === undefined || flow.sinkLine === undefined || flow.sinkEndLine === undefined)
            continue;
          // Byte-identical to RuleEngine.makeFinding's context for this node:
          // pass 1 stored `norm(node.text)` and `enclosingFunctionName(node)`
          // already, so this only re-joins them — it must NOT re-normalize.
          const context = `${flow.sinkContext}\u0000${flow.enclosingFn ?? ""}`;
          const fingerprint = computeFingerprint({ ruleId: rule.id, file: summary.file, context });
          if (found.has(fingerprint)) continue;
          found.set(fingerprint, {
            ruleId: rule.id, analyzer: "sast", severity: rule.severity,
            cwe: rule.cwe, owasp: rule.owasp, message: rule.message, fix: rule.fix,
            file: summary.file, startLine: flow.sinkLine, endLine: flow.sinkEndLine,
            trace, fingerprint, ...groupRef(rule, summary.file),
            // `interprocedural` marks the finding as produced by pass 2, not by
            // the per-file scan: Task 10 attributes benchmark deltas with it,
            // and a reader can see why a finding in a DAO file cites a route
            // file in its trace. `dispatch` is added ONLY when some hop on the
            // path was a tier-2 link, so its absence means every hop on the path
            // that produced it (the one its trace shows) resolved exactly, and
            // its presence lets a consumer rank the finding by the widest set
            // of callees that shared a name along the way.
            metadata: candidates > 0
              ? { interprocedural: true, dispatch: { candidates } }
              : { interprocedural: true },
          });
        } else {
          if (flow.calleeName === undefined || flow.argIndex === undefined) continue;
          // This function is now the caller: resolve the onward name in ITS file,
          // and therefore in ITS language (which the name index is keyed by).
          (candidates > 0 ? deferred : phase.list).push({
            ruleId: item.ruleId,
            callerFile: summary.file,
            callerLang: factsByFile.get(summary.file)?.lang ?? item.callerLang,
            calleeName: flow.calleeName,
            argIndex: flow.argIndex,
            ...(flow.argCount !== undefined ? { argCount: flow.argCount } : {}),
            ...(flow.recvType !== undefined ? { recvType: flow.recvType } : {}),
            ...(flow.receiverless ? { receiverless: true as const } : {}),
            trace,
            ...(candidates > 0 ? { dispatch: candidates } : {}),
          });
        }
      }
    }
  }

  return [...found.values()];
}
