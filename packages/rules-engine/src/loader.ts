import { GUARD_KINDS, type GuardKind } from "./callsum.js";
import { parse } from "yaml";
import { isSeverity } from "@scanx-sec/core";
import type { LanguageId } from "@scanx-sec/parser";
import { getLanguageSupport } from "./languages/index.js";
import { RULE_ID_RE, VALUE_SHAPES, type ValueShape, VIEW_CONTEXTS, VIEW_SPAN_KINDS, type ViewClause, type Rule, type RulePackFile, type RuleLintError, type PatternClause, type TaintClause, type MetavarConstraint, type ContextOperators, type RouteClause, type KeypathClause, type RuleGroup } from "./schema.js";
import { parseKeypath } from "./keypath.js";

/**
 * The YAML key of a parameter-annotation source clause (schema.ts's
 * `ParamAnnotationClause`). Named once, because the loader must recognise it in
 * FOUR places — the three taint clause lists, `extends-sources` and as a stray
 * rule-level key — and every one of them but `taint.sources` is an error.
 */
const PARAM_ANNOTATION_KEY = "param-annotation";

/** The one taint clause list a {@link PARAM_ANNOTATION_KEY} entry may appear in. */
const SOURCES = "sources";

const LANGS: readonly string[] = ["typescript", "tsx", "javascript", "python", "java", "kotlin", "csharp", "php", "go", "ruby", "yaml", "json", "toml", "dockerfile", "xml", "properties", "razor", "aspx"];

/** A pattern that, after trimming, is nothing but a single metavariable (e.g. `$X`)
 * has no structure to match against — it matches every AST node in the language.
 * This mirrors the `$NAME` syntax `substituteMetavars` (pattern.ts) recognizes,
 * without needing to compile the pattern against a grammar. */
const BARE_METAVAR_RE = /^\$[A-Z][A-Z0-9_]*$/;

/**
 * Detects a scanx metavariable TOKEN anywhere in pattern text (not just a bare
 * whole-pattern match like {@link BARE_METAVAR_RE}) — the same `$NAME` shape
 * `substituteMetavars` (pattern.ts) rewrites to a sentinel. Used only by the
 * metavar-collision lint below: in a language whose OWN syntax also uses a
 * `$UPPERCASE` shape (php variables, kotlin string-template interpolation —
 * see {@link LanguageSupport.metavarSigilCollides}), a rule's pattern text is
 * inherently ambiguous between "this is a metavariable capture" and "this is
 * a literal token in that language named that". Language-neutral by design
 * (no language id or grammar fact named here); the gate on WHICH languages
 * this fires for lives entirely in each executor's `metavarSigilCollides`
 * flag, consulted via `getLanguageSupport`. Deliberately NOT exported/reused
 * elsewhere: this is lint-time prose, not a compilation concern (see
 * schema.ts's doc note on `Rule.pattern` for the collision itself).
 */
const METAVAR_TOKEN_RE = /\$[A-Z][A-Z0-9_]*/;

/** The context operators (schema.ts ContextOperators): each a non-empty pattern string or a
 * non-empty list of them, normalized to a list. */
const CONTEXT_KEYS = ["pattern-inside", "pattern-not-inside", "function-contains", "function-not-contains", "file-contains", "file-not-contains"] as const;
function validateContextOps(
  raw: Record<string, unknown>, where: string, err: (message: string) => void,
): ContextOperators {
  const out: ContextOperators = {};
  for (const key of CONTEXT_KEYS) {
    const v = raw[key];
    if (v === undefined) continue;
    const list = typeof v === "string" ? [v] : v;
    if (!Array.isArray(list) || list.length === 0 || !list.every((x) => typeof x === "string" && x.trim() !== "")) {
      err(`${where}${key} must be a non-empty pattern string or a non-empty list of them`);
      continue;
    }
    out[key] = list as string[];
  }
  return out;
}

/** Whether pattern text names the metavariable `$<name>` (whole name, not a prefix). */
export function mentionsMetavar(pattern: string, name: string): boolean {
  return new RegExp("\\$" + name + "(?![A-Za-z0-9_])").test(pattern);
}

/**
 * The constraints a taint rule applies to its SANITIZER matches: only those whose
 * metavar appears in no sink pattern (sanitizer-only metavars such as `$ESC`).
 * A constraint on a sink metavar (`$DATA`) filters sinks, never sanitizers.
 */
export function constraintsForSanitizers(rule: Rule): MetavarConstraint[] {
  const sinks = rule.taint?.sinks.map((s) => s.pattern) ?? [];
  return (rule.constraints ?? []).filter((c) => !sinks.some((p) => mentionsMetavar(p, c.metavar)));
}

/** Validates the constraint operators (`pattern-not`, `constraints`, `in-function`) shared by
 * pattern and taint rules. Never throws: regex compilation is guarded by try/catch and every
 * violation becomes a `RuleLintError` via `err` (hard) or `warn` (soft). */
function validateConstraintOps(
  raw: Record<string, unknown>,
  hasTaint: boolean,
  err: (message: string) => void,
  warn: (message: string) => void,
  // Taint rules only: the rule's sink clause pattern strings, so constraints
  // can be checked against sink captures only (see MetavarConstraint doc).
  sinkPatterns?: string[],
  // Taint rules only: the sanitizer clause patterns — a constraint metavar that
  // appears only there names the sanitizer (`$ESC($X)`) and is evaluated there.
  sanitizerPatterns?: string[],
): { patternNot?: string; constraints?: MetavarConstraint[]; inFunction?: string } {
  let patternNot: string | undefined;
  if (raw["pattern-not"] !== undefined) {
    if (typeof raw["pattern-not"] === "string" && raw["pattern-not"].length > 0) patternNot = raw["pattern-not"];
    else err(`pattern-not must be a non-empty string: ${JSON.stringify(raw["pattern-not"])}`);
  }

  let constraints: MetavarConstraint[] | undefined;
  if (raw.constraints !== undefined) {
    if (Array.isArray(raw.constraints)) {
      const list: MetavarConstraint[] = [];
      for (const entry of raw.constraints) {
        if (entry === null || typeof entry !== "object") { err(`constraints entry must be an object: ${JSON.stringify(entry)}`); continue; }
        const c = entry as Record<string, unknown>;
        const metavar = typeof c.metavar === "string" ? c.metavar : "";
        if (!metavar) err(`constraints entry has an invalid or missing metavar: ${JSON.stringify(c.metavar)}`);

        const hasMatches = c.matches !== undefined;
        const hasIsNotLiteral = c["is-not-literal"] !== undefined;
        const hasNotShape = c["not-shape"] !== undefined;
        const hasTypeMatches = c["type-matches"] !== undefined;
        if (!hasMatches && !hasIsNotLiteral && !hasNotShape && !hasTypeMatches)
          err(`constraints entry for metavar '${metavar}' needs at least one of 'matches', 'is-not-literal', 'not-shape' or 'type-matches'`);
        let typeMatches: string | undefined;
        if (hasTypeMatches) {
          if (typeof c["type-matches"] === "string") {
            try { new RegExp(c["type-matches"]); typeMatches = c["type-matches"]; }
            catch (e) { err(`constraints type-matches for metavar '${metavar}' is not a valid regular expression: ${(e as Error).message}`); }
          } else err(`constraints type-matches for metavar '${metavar}' must be a string`);
        }
        let notShape: ValueShape[] | undefined;
        if (hasNotShape) {
          const v = c["not-shape"];
          if (Array.isArray(v) && v.length > 0 && v.every((s) => (VALUE_SHAPES as readonly unknown[]).includes(s))) notShape = v as ValueShape[];
          else err(`constraints not-shape for metavar '${metavar}' must be a non-empty list of: ${VALUE_SHAPES.join(", ")}`);
        }

        let matches: string | undefined;
        if (hasMatches) {
          if (typeof c.matches === "string") {
            try { new RegExp(c.matches); matches = c.matches; }
            catch (e) { err(`constraints matches for metavar '${metavar}' is not a valid regular expression: ${(e as Error).message}`); }
          } else err(`constraints matches for metavar '${metavar}' must be a string`);
        }

        let isNotLiteral: boolean | undefined;
        if (hasIsNotLiteral) {
          if (typeof c["is-not-literal"] === "boolean") isNotLiteral = c["is-not-literal"];
          else err(`constraints is-not-literal for metavar '${metavar}' must be a boolean`);
        }

        if (!metavar) continue;
        const out: MetavarConstraint = { metavar };
        if (matches !== undefined) out.matches = matches;
        if (isNotLiteral !== undefined) out["is-not-literal"] = isNotLiteral;
        if (notShape !== undefined) out["not-shape"] = notShape;
        if (typeMatches !== undefined) out["type-matches"] = typeMatches;
        list.push(out);

        if (!hasTaint) {
          if (typeof raw.pattern === "string" && !raw.pattern.includes("$" + metavar))
            warn(`constraint metavar $${metavar} does not appear in pattern '${raw.pattern}'`);
        } else {
          // The trap this guards against: a constraint metavar that only
          // appears in a source clause is silently never evaluated — taint-rule
          // constraints run against sink captures, and a metavar that appears in
          // no sink but in a sanitizer is evaluated against that sanitizer's
          // captures (sanitizer-only metavars — see constraintsForSanitizers).
          const inAnySink = (sinkPatterns ?? []).some((p) => mentionsMetavar(p, metavar));
          const inAnySanitizer = (sanitizerPatterns ?? []).some((p) => mentionsMetavar(p, metavar));
          if (!inAnySink && !inAnySanitizer)
            warn(`constraint metavar $${metavar} does not appear in any sink or sanitizer pattern — taint-rule constraints are evaluated against sink captures (and sanitizer-only metavars against sanitizer captures)`);
        }
      }
      constraints = list;
    } else err(`constraints must be a list`);
  }

  let inFunction: string | undefined;
  if (raw["in-function"] !== undefined) {
    if (typeof raw["in-function"] === "string") {
      try { new RegExp(raw["in-function"]); inFunction = raw["in-function"]; }
      catch (e) { err(`in-function is not a valid regular expression: ${(e as Error).message}`); }
    } else err(`in-function must be a string`);
  }

  return { patternNot, constraints, inFunction };
}

/**
 * `inheritedLangs`: the languages the SAME file's `extends-sources` covers. A
 * taint rule whose every language is covered (and which has not opted out with
 * `inherit-sources: false`) may leave `taint.sources` empty — the pack's shared
 * set is its source list. Pack-local on purpose: a rule relying on some OTHER
 * file's shared set would silently lose every source if that file were absent.
 */
const KEYPATH_KEYS = new Set(["path", "equals", "matches", "not-matches", "key-matches", "trail-not-matches", "absent", "also"]);
const EITHER_ENTRY_KEYS = new Set([...KEYPATH_KEYS, "languages", "file-matches"]);

/** A validated keypath clause, or undefined (errors reported through `err`). */
function validateKeypath(raw: unknown, where: string, err: (m: string) => void, entryOf?: readonly string[]): KeypathClause | undefined {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) { err(`${where} must be a mapping`); return undefined; }
  const r = raw as Record<string, unknown>;
  let ok = true;
  const bad = (m: string) => { err(m); ok = false; };
  for (const k of Object.keys(r)) if (!(entryOf ? EITHER_ENTRY_KEYS : KEYPATH_KEYS).has(k)) bad(`${where}: unknown key '${k}'`);
  if (entryOf && r.languages !== undefined) {
    if (Array.isArray(r.languages) && r.languages.length > 0 && r.languages.every((l) => typeof l === "string" && entryOf.includes(l))) {
      // kept below
    } else bad(`${where}.languages must be a non-empty list of the rule's own languages`);
  }
  if (entryOf && r["file-matches"] !== undefined) {
    if (typeof r["file-matches"] !== "string") bad(`${where}.file-matches must be a string (a case-insensitive regex)`);
    else { try { new RegExp(r["file-matches"], "i"); } catch (e) { bad(`${where}.file-matches is not a valid regular expression: ${(e as Error).message}`); } }
  }
  if (typeof r.path !== "string" || parseKeypath(r.path) === null) bad(`${where}.path must be a keypath (a.b, *, [*], [-1], **, "x.y")`);
  const c: KeypathClause = { path: r.path as string };
  if (r.equals !== undefined) {
    if (r.equals === null || ["string", "number", "boolean"].includes(typeof r.equals)) c.equals = r.equals as KeypathClause["equals"];
    else bad(`${where}.equals must be a scalar`);
  }
  for (const k of ["matches", "not-matches", "key-matches", "trail-not-matches"] as const) {
    const v = r[k];
    if (v === undefined) continue;
    if (typeof v !== "string") { bad(`${where}.${k} must be a string (a case-insensitive regex)`); continue; }
    try { new RegExp(v, "i"); c[k] = v; } catch (e) { bad(`${where}.${k} is not a valid regular expression: ${(e as Error).message}`); }
  }
  if (r.absent !== undefined) {
    if (typeof r.absent === "boolean") { if (r.absent) c.absent = true; }
    else bad(`${where}.absent must be true or false`);
  }
  if (r.also !== undefined) {
    if (!Array.isArray(r.also) || r.also.length === 0) bad(`${where}.also must be a non-empty list of keypath clauses`);
    else {
      const also = r.also.map((a, k) => validateKeypath(a, `${where}.also #${k}`, bad));
      if (also.every((a) => a !== undefined)) c.also = also as KeypathClause[];
    }
  }
  if (entryOf && Array.isArray(r.languages)) c.languages = r.languages as LanguageId[];
  if (entryOf && typeof r["file-matches"] === "string") c["file-matches"] = r["file-matches"];
  return ok ? c : undefined;
}

/** Validates a `view:` value: one clause or a non-empty list of them (schema.ts ViewClause). */
function validateView(v: unknown, err: (message: string) => void): ViewClause[] | undefined {
  const list = Array.isArray(v) ? v : [v];
  if (list.length === 0) { err("view must be a clause or a non-empty list of clauses"); return undefined; }
  const known = new Set(["kind", "context", "text-matches", "text-not-matches", "data", "directive"]);
  const regex = (value: unknown, where: string, flags: string): value is string => {
    if (typeof value !== "string") { err(`${where} must be a string (a regex)`); return false; }
    try { new RegExp(value, flags); return true; } catch (e) { err(`${where} is not a valid regular expression: ${(e as Error).message}`); return false; }
  };
  const out: ViewClause[] = [];
  list.forEach((entry, k) => {
    const where = list.length > 1 ? `view #${k}.` : "view.";
    const x = entry as Record<string, unknown> | null;
    if (x === null || typeof x !== "object" || Array.isArray(x) || Object.keys(x).length === 0) { err(`${where.slice(0, -1)} must be a non-empty mapping`); return; }
    for (const key of Object.keys(x)) if (!known.has(key)) err(`${where}${key}: unknown key '${key}'`);
    const c: ViewClause = {};
    for (const [key, allowed] of [["kind", VIEW_SPAN_KINDS], ["context", VIEW_CONTEXTS]] as const) {
      const val = x[key];
      if (val === undefined) continue;
      if (Array.isArray(val) && val.length > 0 && val.every((s) => typeof s === "string" && (allowed as readonly string[]).includes(s))) c[key] = val as string[];
      else err(`${where}${key} must be a non-empty list of: ${allowed.join(", ")}`);
    }
    for (const key of ["text-matches", "text-not-matches"] as const)
      if (x[key] !== undefined && regex(x[key], `${where}${key}`, "")) c[key] = x[key] as string;
    if (x.data !== undefined) {
      const d = x.data as Record<string, unknown> | null;
      if (d !== null && typeof d === "object" && !Array.isArray(d) && Object.values(d).every((s) => ["string", "number", "boolean"].includes(typeof s)))
        c.data = d as Record<string, string | number | boolean>;
      else err(`${where}data must be a mapping of scalar values`);
    }
    if (x.directive !== undefined) {
      const d = x.directive as Record<string, unknown> | null;
      if (d === null || typeof d !== "object" || Array.isArray(d) || typeof d.attr !== "string" || d.attr.trim() === "") err(`${where}directive needs a non-empty attr`);
      else {
        const dir: NonNullable<ViewClause["directive"]> = { attr: d.attr };
        let good = true;
        for (const key of ["name", "value"] as const)
          if (d[key] !== undefined) { if (regex(d[key], `${where}directive.${key}`, "i")) dir[key] = d[key] as string; else good = false; }
        if (good) c.directive = dir;
      }
    }
    out.push(c);
  });
  return out;
}

function validateRule(
  raw: Record<string, unknown>, file: string, errors: RuleLintError[], inheritedLangs: ReadonlySet<string> = new Set(),
): Rule | null {
  const id = typeof raw.id === "string" ? raw.id : undefined;
  const where = { file, ruleId: id };
  let ok = true;
  const err = (message: string) => { errors.push({ ...where, message }); ok = false; };
  const warn = (message: string) => { errors.push({ ...where, message, level: "warning" as const }); };

  if (!id || !RULE_ID_RE.test(id)) err(`invalid or missing id: ${JSON.stringify(raw.id)}`);
  if (!isSeverity(raw.severity)) err(`invalid severity: ${JSON.stringify(raw.severity)}`);
  const languages = Array.isArray(raw.languages) ? raw.languages : [];
  if (languages.length === 0 || languages.some((l) => !LANGS.includes(l as string)))
    err(`languages must be a non-empty list of supported language ids`);
  if (typeof raw.message !== "string" || raw.message.trim() === "") err("message is required");
  const hasPattern = typeof raw.pattern === "string";
  const hasTaint = raw.taint !== undefined && raw.taint !== null;
  const hasEither = raw["pattern-either"] !== undefined;
  const hasRoute = raw.route !== undefined;
  const hasKeypath = raw.keypath !== undefined || raw["keypath-either"] !== undefined;
  const hasView = raw.view !== undefined;
  if (raw.keypath !== undefined && raw["keypath-either"] !== undefined) err("rule must not have both 'keypath' and 'keypath-either'");
  if ([hasPattern, hasTaint, hasEither, hasRoute, hasKeypath, hasView].filter(Boolean).length !== 1)
    err("rule must have exactly one of 'pattern', 'pattern-either', 'taint', 'route', 'keypath' or 'view'");
  const view = hasView ? validateView(raw.view, err) : undefined;
  if (hasView && languages.some((l) => !getLanguageSupport(l as LanguageId)?.view))
    err("a view rule's languages must all be view languages");
  const keypath = raw.keypath !== undefined ? validateKeypath(raw.keypath, "keypath", err) : undefined;
  let keypathEither: KeypathClause[] | undefined;
  if (raw["keypath-either"] !== undefined) {
    const list = raw["keypath-either"];
    if (!Array.isArray(list) || list.length === 0) err("keypath-either must be a non-empty list of keypath clauses");
    else {
      const entries = list.map((e, k) => validateKeypath(e, `keypath-either entry #${k}`, err, languages as string[]));
      if (entries.every((e) => e !== undefined)) keypathEither = entries as KeypathClause[];
    }
  }
  let fileMatches: string | undefined;
  if (raw["file-matches"] !== undefined) {
    const v = raw["file-matches"];
    if (typeof v !== "string") err("file-matches must be a string (a case-insensitive regex)");
    else { try { new RegExp(v, "i"); fileMatches = v; } catch (e) { err(`file-matches is not a valid regular expression: ${(e as Error).message}`); } }
  }
  if (raw.views !== undefined && typeof raw.views !== "boolean") err(`views must be true or false: ${JSON.stringify(raw.views)}`);
  let route: RouteClause | undefined;
  if (hasRoute) {
    const r = raw.route as Record<string, unknown> | null;
    if (r === null || typeof r !== "object" || Array.isArray(r)) err("route must be a mapping");
    else {
      route = {};
      const known = new Set(["frameworks", "methods", "path-matches", "path-not-matches", "requires-guard", "forbids-guard", "handler-contains", "handler-not-contains"]);
      for (const k of Object.keys(r)) if (!known.has(k)) err(`route: unknown key '${k}'`);
      if (r.methods !== undefined) {
        if (Array.isArray(r.methods) && r.methods.length > 0 && r.methods.every((m) => typeof m === "string" && /^[A-Za-z]+$/.test(m)))
          route.methods = (r.methods as string[]).map((m) => m.toUpperCase());
        else err("route.methods must be a non-empty list of HTTP method names");
      }
      if (r.frameworks !== undefined) {
        if (Array.isArray(r.frameworks) && r.frameworks.length > 0 && r.frameworks.every((f) => typeof f === "string" && f !== ""))
          route.frameworks = r.frameworks as string[];
        else err("route.frameworks must be a non-empty list of framework names");
      }
      for (const k of ["path-matches", "path-not-matches", "requires-guard", "forbids-guard"] as const) {
        const v = r[k];
        if (v === undefined) continue;
        if (typeof v !== "string") { err(`route.${k} must be a string (a case-insensitive regex)`); continue; }
        try { new RegExp(v, "i"); route[k] = v; } catch (e) { err(`route.${k} is not a valid regular expression: ${(e as Error).message}`); }
      }
      for (const k of ["handler-contains", "handler-not-contains"] as const) {
        const v = r[k];
        if (v === undefined) continue;
        const list = typeof v === "string" ? [v] : v;
        if (Array.isArray(list) && list.length > 0 && list.every((x) => typeof x === "string" && x.trim() !== "")) route[k] = list as string[];
        else err(`route.${k} must be a non-empty pattern string or a non-empty list of them`);
      }
    }
  }
  let unlessProject: string[] | undefined;
  if (raw["unless-project-contains"] !== undefined) {
    const v = raw["unless-project-contains"];
    const list = typeof v === "string" ? [v] : v;
    if (Array.isArray(list) && list.length > 0 && list.every((x) => typeof x === "string" && x.trim() !== "")) unlessProject = list as string[];
    else err("unless-project-contains must be a non-empty pattern string or a non-empty list of them");
  }
  let ifProject: string[] | undefined;
  if (raw["if-project-contains"] !== undefined) {
    const v = raw["if-project-contains"];
    const list = typeof v === "string" ? [v] : v;
    if (Array.isArray(list) && list.length > 0 && list.every((x) => typeof x === "string" && x.trim() !== "")) ifProject = list as string[];
    else err("if-project-contains must be a non-empty pattern string or a non-empty list of them");
  }
  let group: RuleGroup | undefined;
  if (raw.group !== undefined) {
    const g = raw.group as Record<string, unknown> | null;
    if (g === null || typeof g !== "object" || Array.isArray(g)) err("group must be an object { by, title }");
    else if (Object.keys(g).some((k) => k !== "by" && k !== "title"))
      err(`group has unknown key ${Object.keys(g).filter((k) => k !== "by" && k !== "title").join(", ")} (allowed: by, title)`);
    else if (g.by !== "project" && g.by !== "file") err(`group.by must be 'project' or 'file': ${JSON.stringify(g.by)}`);
    else if (typeof g.title !== "string" || g.title.trim() === "" || /[\r\n]/.test(g.title)) err("group.title must be a non-empty single-line string");
    else group = { by: g.by, title: g.title };
  }
  let either: PatternClause[] | undefined;
  if (hasEither) {
    const list = raw["pattern-either"];
    if (!Array.isArray(list) || list.length === 0) err("pattern-either must be a non-empty list of { pattern, pattern-not? } entries");
    else {
      either = [];
      list.forEach((e, k) => {
        const x = e as Record<string, unknown> | null;
        if (x === null || typeof x !== "object" || typeof x.pattern !== "string" || x.pattern.trim() === "") {
          err(`pattern-either entry #${k} needs a non-empty string pattern`);
          return;
        }
        const pc: PatternClause = { pattern: x.pattern, ...validateContextOps(x, `pattern-either entry #${k} `, err) };
        const pn = x["pattern-not"];
        if (pn !== undefined) {
          if (typeof pn === "string" && pn.length > 0) pc["pattern-not"] = pn;
          else err(`pattern-either entry #${k} pattern-not must be a non-empty string`);
        }
        const ip = x["if-project-contains"];
        if (ip !== undefined) {
          const ipl = typeof ip === "string" ? [ip] : ip;
          if (Array.isArray(ipl) && ipl.length > 0 && ipl.every((s) => typeof s === "string" && s.trim() !== "")) pc["if-project-contains"] = ipl as string[];
          else err(`pattern-either entry #${k} if-project-contains must be a non-empty pattern string or a non-empty list of them`);
        }
        either!.push(pc);
      });
    }
  }
  if (hasPattern && BARE_METAVAR_RE.test((raw.pattern as string).trim())) {
    errors.push({
      ...where, level: "warning",
      message: `pattern '${(raw.pattern as string).trim()}' is a bare metavariable and matches every AST node`,
    });
  }
  // A parameter-annotation clause is a SOURCE-only shape, so it is an error
  // as a rule-level key whether or not the rule has a taint block: a pattern
  // rule has no source list at all, and a taint rule's sources are inside
  // `taint`, never beside it.
  if (raw[PARAM_ANNOTATION_KEY] !== undefined)
    err(`${PARAM_ANNOTATION_KEY} is only valid as an entry of taint.sources, not as a rule-level key`);

  const inheritRaw = raw["inherit-sources"];
  if (inheritRaw !== undefined && typeof inheritRaw !== "boolean")
    err(`inherit-sources must be true or false: ${JSON.stringify(inheritRaw)}`);
  const inherits = inheritRaw !== false;
  let taint: TaintClause | undefined;
  const paramAnnotations: string[] = [];
  let routeParams = false;
  if (raw["route-params"] !== undefined) err("route-params is only valid as an entry of taint.sources, not as a rule-level key");
  if (hasTaint) {
    const t = raw.taint as Record<string, unknown>;
    /** Parses one taint clause list. `kind` is the list's own name: it names
     * the list in every message, and is the ONLY thing that decides whether a
     * parameter-annotation entry is allowed here. */
    const clause = (v: unknown, kind: string): PatternClause[] => {
      if (!Array.isArray(v)) return [];
      const out: PatternClause[] = [];
      for (const entry of v) {
        const x = entry as Record<string, unknown> | null;
        if (x !== null && typeof x === "object" && x["route-params"] !== undefined) {
          if (kind !== SOURCES) { err(`route-params is only valid in taint.${SOURCES}, not taint.${kind}`); continue; }
          if (x["route-params"] !== true) { err("route-params must be true"); continue; }
          routeParams = true;
          continue;
        }
        if (x !== null && typeof x === "object" && x[PARAM_ANNOTATION_KEY] !== undefined) {
          if (kind !== SOURCES) {
            err(`${PARAM_ANNOTATION_KEY} is only valid in taint.${SOURCES}, not taint.${kind}`);
            continue;
          }
          const name = x[PARAM_ANNOTATION_KEY];
          if (typeof name !== "string" || name.trim() === "") {
            err(`${PARAM_ANNOTATION_KEY} must be a non-empty annotation name: ${JSON.stringify(name)}`);
            continue;
          }
          const bare = name.trim();
          // Both shapes a rule author reaches for by habit, and both of which
          // can NEVER match: what the engine compares against is the
          // annotation's own name leaf, which carries neither the sigil the
          // use site is written with nor a package prefix.
          if (bare.startsWith("@"))
            warn(
              `${PARAM_ANNOTATION_KEY} '${bare}' carries the annotation sigil; matching is name-based, so drop the leading @ or this source can never match`,
            );
          else if (bare.includes("."))
            warn(
              `${PARAM_ANNOTATION_KEY} '${bare}' is package-qualified; matching is name-based, so use the bare annotation name (the last segment) or this source can never match`,
            );
          paramAnnotations.push(bare);
          continue;
        }
        if (typeof x?.pattern !== "string") continue; // unchanged: silently ignored
        // Context operators on a SINK entry filter that sink clause alone (depth phase 3 fix pass).
        // On a source or sanitizer entry they would be dead: a warning, not an error — the rule
        // still loads (a user rule that loaded before this lint must not vanish).
        const pc: PatternClause = kind === "sinks"
          ? { pattern: x.pattern, ...validateContextOps(x, `taint.sinks entry '${x.pattern}' `, err) }
          : { pattern: x.pattern };
        if (kind !== "sinks")
          for (const op of CONTEXT_KEYS)
            if (x[op] !== undefined)
              warn(`taint.${kind} entry '${x.pattern}' has ${op}, which is not applied per clause — put it on the rule (it then filters every sink) or on a sink entry`);
        if (x.taints !== undefined) {
          if (kind !== SOURCES) err(`taints is only valid on taint.${SOURCES} entries`);
          else if (x.taints !== "address-args") err(`taints must be "address-args": ${JSON.stringify(x.taints)}`);
          else pc.taints = "address-args";
        }
        const pn = x["pattern-not"];
        if (pn !== undefined) {
          if (typeof pn === "string" && pn.length > 0) pc["pattern-not"] = pn;
          else err(`clause pattern-not must be a non-empty string: ${JSON.stringify(pn)}`);
        }
        out.push(pc);
      }
      return out;
    };
    taint = {
      sources: clause(t[SOURCES], SOURCES),
      sinks: clause(t.sinks, "sinks"),
      sanitizers: clause(t.sanitizers, "sanitizers"),
    };
    if (paramAnnotations.length > 0) taint.paramAnnotations = paramAnnotations;
    if (routeParams) taint.routeParams = true;
    const frc = t["field-reads-clean"];
    if (frc !== undefined) {
      if (typeof frc !== "boolean") err(`taint.field-reads-clean must be true or false: ${JSON.stringify(frc)}`);
      else if (frc) taint.fieldReadsClean = true;
    }
    const scalar = t["scalar-taint"];
    if (scalar !== undefined) {
      if (typeof scalar !== "boolean") err(`taint.scalar-taint must be true or false: ${JSON.stringify(scalar)}`);
      else if (scalar) taint.scalarTaint = true;
    }
    const lookups = t.lookups;
    if (lookups !== undefined) {
      if (lookups !== "clean" && lookups !== "source") err(`taint.lookups must be clean or source: ${JSON.stringify(lookups)}`);
      else taint.lookups = lookups;
    }
    const guards = t.guards;
    if (guards !== undefined) {
      if (!Array.isArray(guards) || !guards.every((g) => typeof g === "string" && (GUARD_KINDS as readonly string[]).includes(g)))
        err(`taint.guards must be a list of ${GUARD_KINDS.join(" / ")}: ${JSON.stringify(guards)}`);
      else taint.guards = [...new Set(guards as GuardKind[])];
    }
    // A rule whose only sources are parameter annotations is complete.
    const coveredByPack = inherits && languages.length > 0 && languages.every((l) => inheritedLangs.has(l as string));
    if (taint.sources.length === 0 && paramAnnotations.length === 0 && !routeParams && !coveredByPack)
      err(`taint.${SOURCES} must contain at least one pattern`);
    if (taint.sinks.length === 0) err("taint.sinks must contain at least one pattern");
  }

  // Parameter-annotation support is an EXECUTOR fact (`paramAnnotationSpec`),
  // consulted through `getLanguageSupport` exactly as the metavar-collision
  // lint consults `metavarSigilCollides` — never a hardcoded language id.
  //
  // RULING: warn, never hard-error. A rule lists several languages, and a hard
  // error would drop it for ALL of them over a clause that is merely inert in
  // one; the rule's pattern sources keep working everywhere, and the engine
  // seeds nothing where no executor declares the shape (no runtime warning
  // either — it would repeat per file, and the load-time note already said it).
  for (const lang of paramAnnotations.length > 0 ? languages : [])
    if (!getLanguageSupport(lang as LanguageId)?.paramAnnotationSpec)
      warn(
        `${PARAM_ANNOTATION_KEY} sources are inert for ${String(lang)}: its executor declares no parameter-annotation support`,
      );
  const { patternNot, constraints, inFunction } =
    validateConstraintOps(raw, hasTaint, err, warn, taint?.sinks.map((s) => s.pattern),
      taint?.sanitizers?.map((s) => s.pattern));

  // metavar-collision lint (spec §5, FINAL SHAPE ruling — see the doc
  // comment on METAVAR_TOKEN_RE): a rule whose `languages` is SINGLE-language
  // (a multi-language rule's pattern text is not uniquely that one language's
  // concern) AND whose language's executor declares `metavarSigilCollides`
  // (php, kotlin — see types.ts) AND whose pattern text contains ANY
  // `$UPPERCASE` token gets exactly ONE warning-level, informational note for
  // the whole rule — never one per token, and never gated on which specific
  // metavar it is (an upstream $X that legitimately captures is just as
  // informative to flag as one that collides, since either way a literal
  // same-named language variable could never be written in this rule's
  // pattern text). Consults the flag via `getLanguageSupport`, never a
  // hardcoded language id (I3, no-hardcoding: grammar/language facts belong
  // in executors only).
  if (languages.length === 1 && getLanguageSupport(languages[0] as LanguageId)?.metavarSigilCollides) {
    const lang = languages[0] as string;
    const patternTexts: string[] = [];
    if (hasPattern) patternTexts.push(raw.pattern as string);
    for (const e of either ?? []) { patternTexts.push(e.pattern); if (e["pattern-not"]) patternTexts.push(e["pattern-not"]); }
    if (patternNot) patternTexts.push(patternNot);
    for (const clause of [...(taint?.sources ?? []), ...(taint?.sinks ?? []), ...(taint?.sanitizers ?? [])]) {
      patternTexts.push(clause.pattern);
      if (clause["pattern-not"]) patternTexts.push(clause["pattern-not"]);
    }
    if (patternTexts.some((t) => METAVAR_TOKEN_RE.test(t))) {
      warn(
        `${lang} rule uses metavariable syntax $NAME; a literal ${lang.toUpperCase()} variable named $NAME cannot be expressed (docs: metavariables)`,
      );
    }
  }

  const context = validateContextOps(raw, "", err);
  if (!ok) return null;
  return {
    ...context,
    id: id!, severity: raw.severity as Rule["severity"], languages: languages as LanguageId[],
    message: raw.message as string,
    cwe: typeof raw.cwe === "string" ? raw.cwe : undefined,
    owasp: typeof raw.owasp === "string" ? raw.owasp : undefined,
    fix: typeof raw.fix === "string" ? raw.fix : undefined,
    pattern: hasPattern ? (raw.pattern as string) : undefined,
    ...(either ? { "pattern-either": either } : {}),
    "pattern-not": patternNot,
    constraints,
    "in-function": inFunction,
    ...(inheritRaw === false ? { "inherit-sources": false } : {}),
    ...(route ? { route } : {}),
    ...(view ? { view } : {}),
    ...(keypath ? { keypath } : {}),
    ...(keypathEither ? { "keypath-either": keypathEither } : {}),
    ...(fileMatches !== undefined ? { "file-matches": fileMatches } : {}),
    ...(raw.views === false ? { views: false } : {}),
    ...(unlessProject ? { "unless-project-contains": unlessProject } : {}),
    ...(ifProject ? { "if-project-contains": ifProject } : {}),
    ...(group ? { group } : {}),
    taint,
  };
}

export function parseRuleFile(yamlText: string, file: string): { pack: RulePackFile | null; errors: RuleLintError[] } {
  const errors: RuleLintError[] = [];
  let doc: unknown;
  try { doc = parse(yamlText); } catch (e) {
    return { pack: null, errors: [{ file, message: `malformed yaml: ${(e as Error).message}` }] };
  }
  if (doc === null || typeof doc !== "object") return { pack: null, errors: [{ file, message: "empty or non-object rule file" }] };
  const d = doc as Record<string, unknown>;

  // Determine if this is a pack file or single rule: only apply single-rule fallback if no pack-level keys
  const isPack = Array.isArray(d.rules) || d["extends-sources"] !== undefined;

  let rawRules: Record<string, unknown>[] = [];
  if (Array.isArray(d.rules)) {
    // Filter rules array: separate objects from non-objects, report non-objects as errors
    const allRules = d.rules as unknown[];
    for (let i = 0; i < allRules.length; i++) {
      const r = allRules[i];
      if (r !== null && typeof r === "object") {
        rawRules.push(r as Record<string, unknown>);
      } else {
        errors.push({ file, message: `rule entry #${i} is not an object` });
      }
    }
  } else if (!isPack) {
    // Single-rule fallback: only if no pack-level keys
    rawRules = [d];
  }

  const ext = d["extends-sources"] as Record<string, unknown> | undefined;
  // Validated BEFORE the rules: only a block that actually contributes sources
  // may stand in for a rule's own (`sources: []`). A block rejected below
  // covers nothing, so such a rule is reported as sourceless, not loaded blind.
  let extendsSources: RulePackFile["extendsSources"];
  if (ext) {
    const languages = Array.isArray(ext.languages) ? (ext.languages as LanguageId[]) : [];
    const rawSources: unknown[] = Array.isArray(ext.sources) ? ext.sources : [];
    // Rejected LOUDLY rather than filtered away with the other non-pattern
    // entries: extends-sources merges into every rule of a language, and a
    // silently dropped clause here would look like a working global source.
    let extOk = true;
    for (const s of rawSources)
      if (s !== null && typeof s === "object" && (s as Record<string, unknown>)[PARAM_ANNOTATION_KEY] !== undefined) {
        errors.push({ file, message: `${PARAM_ANNOTATION_KEY} is not supported in extends-sources; put it in a rule's taint.${SOURCES}` });
        extOk = false;
      }
    const sources = (rawSources as PatternClause[]).filter((s) => typeof s?.pattern === "string");
    if (!extOk) { /* already reported: contribute no extra sources at all */ }
    else if (languages.length === 0 || sources.length === 0)
      errors.push({ file, message: "extends-sources needs non-empty languages and sources" });
    else extendsSources = { languages, sources };
  }
  const inheritedLangs = new Set<string>(extendsSources?.languages ?? []);
  const rules = rawRules.map((r) => validateRule(r, file, errors, inheritedLangs)).filter((r): r is Rule => r !== null);
  return { pack: { rules, extendsSources }, errors };
}

export function loadRuleFiles(files: { file: string; text: string }[]) {
  const rules: Rule[] = []; const errors: RuleLintError[] = [];
  const extraSources = new Map<LanguageId, PatternClause[]>();
  for (const f of files) {
    const { pack, errors: es } = parseRuleFile(f.text, f.file);
    errors.push(...es);
    if (!pack) continue;
    rules.push(...pack.rules);
    if (pack.extendsSources)
      for (const lang of pack.extendsSources.languages)
        extraSources.set(lang, [...(extraSources.get(lang) ?? []), ...pack.extendsSources.sources]);
  }
  const seen = new Set<string>();
  for (const r of rules)
    if (seen.has(r.id)) errors.push({ file: "(multiple)", ruleId: r.id, message: `duplicate rule id ${r.id}` });
    else seen.add(r.id);
  return { rules, errors, extraSources };
}

export function effectiveTaint(rule: Rule, extraSources: Map<LanguageId, PatternClause[]>, lang: LanguageId): TaintClause {
  const t = rule.taint!;
  if (rule["inherit-sources"] === false) return t;
  return { ...t, sources: [...t.sources, ...(extraSources.get(lang) ?? [])] };
}
