import type { GuardKind } from "./callsum.js";
import type { Severity } from "@scanx-sec/core";
import type { LanguageId } from "@scanx-sec/parser";

export const RULE_ID_RE = /^[a-z0-9][a-z0-9.\-]*$/;

/**
 * PHP NOTE: `$NAME` (uppercase) is scanx's metavariable syntax in every
 * pattern-bearing field here (`pattern`, `pattern-not`, a taint clause's
 * `pattern`/`pattern-not`) — but in PHP source, `$NAME` is ALSO how you write
 * an ordinary, literal variable. A php-language rule cannot express a literal
 * PHP variable whose name happens to look like a metavariable (uppercase
 * first letter): `$DATA`, `$X`, etc. always capture. This is a real
 * expressiveness gap, not a bug — PHP superglobals (`$_GET`, `$_POST`, ...)
 * are unaffected because they start with `_`, not `[A-Z]` (see
 * `substituteMetavars` in pattern.ts). The loader lints a php-only rule whose
 * pattern text contains this shape with one informational warning per rule
 * (`loader.ts`'s `METAVAR_TOKEN_RE` check, gated by each language's
 * `LanguageSupport.metavarSigilCollides` flag — kotlin's string-template
 * interpolation has the identical hazard and is covered the same way)
 * rather than trying to guess which occurrences are "intentional".
 *
 * ELLIPSIS NOTE: a standalone `...` in pattern text (e.g. `f($X, ...)`) means
 * "zero or more remaining arguments" (matcher.ts) — UNIFORMLY, in every
 * supported grammar. `f($X, ...)` therefore matches `f(a)`, `f(a, b)` and
 * `f(a, b, c)` alike, and a rule needs ONE clause per sink shape, never one
 * per call arity.
 *
 * A grammar that wraps each call argument in a dedicated node (kotlin's
 * `value_argument`, csharp's `argument`) parses the ellipsis INSIDE such a
 * wrapper rather than as a child of the argument list. Its executor declares
 * the wrapper type in `LanguageSupport.argWrapperTypes` (languages/types.ts),
 * which is the only thing the matcher needs to read the ellipsis through it;
 * a flat grammar declares nothing and is unaffected. That mechanism is not a
 * rule author's concern — it is the same `...` everywhere.
 *
 * A NAMED argument (kotlin's `f(x = v)`) is not matched positionally by a
 * value pattern.
 *
 * SEVERAL ELLIPSES (Plan 8): `...` is also a `{...}` / `[...]` element and a
 * `@...` decorator slot, and a list may hold more than one. The LAST ellipsis
 * of a list is anchored — it consumes exactly what the rest of the pattern
 * leaves over (`f($A, ..., $B)` binds B to the last argument). An EARLIER one
 * searches: `f(..., k=v, ...)` / `{..., $N: $V, ...}` try each split in order,
 * and the rule's `constraints` veto a split whose bindings they reject, so a
 * constrained metavariable between two ellipses finds the element the
 * constraint wants. (Taint SINK clauses are matched without that veto: there a
 * constrained metavariable between two ellipses binds the first split — write
 * literal entries instead.)
 */
/**
 * CONTEXT OPERATORS (Plan 9). Each is a list of patterns (a single string in
 * YAML is accepted and normalized to a one-element list); every one of them
 * sees the match's captures, so a metavariable bound by the rule's pattern
 * must bind the SAME text inside (`open($P)` + `os.path.exists($P)`).
 *   - `pattern-inside`: some ANCESTOR of the matched node, up to and including
 *     its enclosing function unit, matches one of the patterns.
 *   - `pattern-not-inside`: no such ancestor matches any of them.
 *   - `function-contains`: some node ANYWHERE in the enclosing function unit
 *     (the file, at top level) matches one of the patterns — "the handler also
 *     calls X", however deeply X is nested.
 *   - `function-not-contains`: no node there matches any of them.
 *   - `file-contains` / `file-not-contains` (depth phase 3 fix pass): the same,
 *     over the WHOLE file — an import, a class annotation, a same-file
 *     definition that shadows a library name.
 * Allowed on a rule (pattern, pattern-either and taint rules alike — for a
 * taint rule they filter every sink), on a `pattern-either` entry, and on a
 * single `taint.sinks` entry (they then filter that sink clause alone; on a
 * source or sanitizer entry they are not applied and the loader warns).
 * A block pattern's `...;` (`if ($C) { ...; }`, python/kotlin/go `...`) is
 * zero-or-more statements in every supported grammar.
 */
export interface ContextOperators {
  "pattern-inside"?: string[];
  "pattern-not-inside"?: string[];
  "function-contains"?: string[];
  "function-not-contains"?: string[];
  "file-contains"?: string[];
  "file-not-contains"?: string[];
}

/**
 * A `route:` rule (Plan 9): evaluated against every route the file's
 * framework registrations declare (routes.ts). Every present key must hold for
 * a route to be reported (at its registration / handler). Regexes are
 * CASE-INSENSITIVE. `methods` matches a route with any listed method, or one
 * that accepts every method. A route whose path is unknown (null) never
 * satisfies `path-matches` and is never excluded by `path-not-matches`.
 * `requires-guard`: no guard name matches. `forbids-guard`: some guard does.
 * `handler-contains` / `handler-not-contains`: a node in the handler does /
 * no node does match one of the patterns, with the rule's `constraints` as a
 * veto on that match; a route whose handler is not in the file is skipped by
 * any rule that inspects the handler.
 */
/** The span kinds a view executor reports (languages/view-types.ts ViewSpan.kind). */
export const VIEW_SPAN_KINDS = ["encoded", "raw", "bind", "block", "directive", "form"] as const;
/** The markup contexts of a view span (languages/view-types.ts MarkupContext). */
export const VIEW_CONTEXTS = ["html", "attribute", "url-attribute", "event-attribute", "script", "style"] as const;

/**
 * A `view:` rule entry: matches the output / form / directive spans a view
 * executor reports. Every present key must hold (a rule's list of entries is any-of).
 */
export interface ViewClause {
  /** Any of these span kinds. */
  kind?: string[];
  /** Any of these markup contexts. */
  context?: string[];
  /** The span text (as written in the view) matches this regex (case-sensitive: code). */
  "text-matches"?: string;
  /** The span text does not match this regex (constants, safe wrappers). */
  "text-not-matches"?: string;
  /** Every key equals the span's data value (strings compare case-insensitively). */
  data?: Record<string, string | number | boolean>;
  /** A directive span: its name matches `name`, and attribute `attr` is present with a value matching `value` (case-insensitive regexes). */
  directive?: { name?: string; attr: string; value?: string };
}

export interface RouteClause {
  /** Route spec frameworks (executor `routeSpecs[].framework`) this rule applies to; omitted = all. */
  frameworks?: string[];
  methods?: string[];
  "path-matches"?: string;
  "path-not-matches"?: string;
  "requires-guard"?: string;
  "forbids-guard"?: string;
  "handler-contains"?: string[];
  "handler-not-contains"?: string[];
}

export interface PatternClause extends ContextOperators {
  /** Only in taint.sources: see {@link SourceTaints}. */
  taints?: SourceTaints;
  /**
   * Only in a view language's `extends-sources`: this source is the view's MODEL.
   * Controller -> view linking switches it per view (on when some render passes
   * request data, off when every render's model is clean; unlinked views use
   * `sast.views.modelSourceWhenUnlinked`).
   */
  "view-model"?: boolean;
  pattern: string;
  "pattern-not"?: string;
  /**
   * Only on a `pattern-either` entry (FP tuning C1): this entry reports only when
   * SOME scanned file matches one of these patterns (the rule's constraints
   * applying) — the rule-level `if-project-contains`, for one entry. E.g. a
   * stateless API's disabled CSRF matters only when the project carries its
   * token in a cookie.
   */
  "if-project-contains"?: string[];
}

/**
 * A taint SOURCE clause that names an ANNOTATION a function parameter carries,
 * rather than an expression shape (spec §3, W3a). Written in YAML as one entry
 * of `taint.sources`:
 *
 * ```yaml
 * sources:
 *   - { pattern: "request.getParameter($X)" }
 *   - { param-annotation: RequestParam }
 * ```
 *
 * THE NAME IS BARE, AND MATCHING IS NAME-BASED. `RequestParam`, never
 * `org.springframework.web.bind.annotation.RequestParam`: what the engine
 * compares against is the annotation's own name leaf as the grammar reports it
 * at the use site (`@RequestParam`), and real code writes the import, not the
 * package prefix. A rule that spells a dotted name gets a loader warning and
 * will simply never match. Consequently the clause CANNOT distinguish two
 * same-named annotations from different packages — an accepted, documented
 * imprecision, identical in kind to the name-based resolution the
 * interprocedural linker already performs.
 *
 * VALID ONLY IN `taint.sources`. A sink or sanitizer describes an expression
 * the propagation walk meets, which an annotation on a parameter is not; the
 * loader hard-errors on the clause anywhere else (including `extends-sources`
 * and as a rule-level key).
 */
export interface ParamAnnotationClause {
  "param-annotation": string;
}

/** What one entry of the YAML `taint.sources` list may be. */
export type SourceClause = PatternClause | ParamAnnotationClause;

/**
 * Plan 12: a `taint.sources` entry `{ pattern, taints: "address-args" }` is an
 * OUT-ARGUMENT source — when the pattern matches a call, each address-of
 * argument (`&x`, see LanguageSupport.addressOf) binds `x` as tainted from
 * there on (go `rows.Scan(&name)`). The call itself is not a source.
 */
export type SourceTaints = "address-args";

export interface TaintClause {
  /**
   * The PATTERN entries of the YAML `sources` list. The list itself is
   * heterogeneous ({@link SourceClause}); the loader partitions it so every
   * downstream consumer that compiles pattern text keeps seeing pattern
   * clauses only.
   */
  sources: PatternClause[];
  /**
   * Bare annotation names taken from the `{ param-annotation: N }` entries of
   * that same `sources` list — a DERIVED field, not a YAML key. Absent or
   * empty means the rule seeds no parameter from an annotation.
   */
  paramAnnotations?: string[];
  /**
   * `{ route-params: true }` in `sources` (Plan 12): the request-bound
   * parameters of every route handler are sources. A DERIVED field. Rules that
   * inherit their pack's sources get it wherever the executor declares
   * `handlerParamSources`; this flag is for `inherit-sources: false` rules.
   */
  routeParams?: boolean;
  /**
   * YAML `taint.field-reads-clean: true` (Plan 13): a member read (`mail.To`) of an
   * object tainted as a WHOLE is not tainted — only the object itself and reads that
   * a source matches directly are. For name-based sources (sensitive-log), where one
   * secret field must not taint the object's other fields.
   */
  fieldReadsClean?: boolean;
  /**
   * YAML `taint.scalar-taint: true` (FP tuning R1 / R3): the rule is about request
   * data's SCALAR derivatives, so (1) `param-annotation` sources keep parameters whose
   * declared type is a typed scalar (an int, a UUID, a date, a `List<Short>`), and
   * (2) taint still flows through the executor's non-value positions (conditions,
   * comparisons, boolean and size calls — see `LanguageSupport.nonValuePositions`).
   * By default neither carries taint: a number or a boolean cannot carry an
   * injection payload. A rule about request-controlled SIZES (allocation) or
   * request-chosen PRIVILEGES (`setAdmin("true".equals(p))`) needs exactly those.
   */
  scalarTaint?: boolean;
  /**
   * YAML `taint.lookups: clean | source` (FP tuning R4): what the result of a stored-data
   * LOOKUP (`jdbc.query(...)`, `repo.findByCode(c)`, `repo.getUserById(id)` — the executor's
   * `callSummaries.lookupCalls`, or `sast.lookupCalls`) is. `clean`: what the store holds,
   * not the request's text — its arguments do not taint it (java.sql-injection: request
   * data used to FIND a row is not SQL). `source`: stored data, a source of its own
   * (java.sql-injection-stored: second-order SQL). Absent: an ordinary call.
   */
  lookups?: "clean" | "source";
  /**
   * YAML `taint.guards: [allowlist, egress]` (FP tuning R5 / G1): the kinds of summarized
   * guard that clear a tainted name for the rest of its block — `allowlist` (checked
   * against a constant collection or pattern, or parsed into a closed set, and thrown /
   * returned on failure), `egress` (an outbound target vetted by a private-address check
   * that throws). `sast.taintGuards.<category>` names guard methods by configuration.
   */
  guards?: GuardKind[];
  sinks: PatternClause[];
  sanitizers?: PatternClause[];
}

/**
 * For a plain pattern rule, a constraint's `metavar` is evaluated against
 * that rule's `pattern` capture. For a **taint** rule, constraints are
 * evaluated against the SINK clause's captures. A metavar that appears in
 * no sink pattern but in a `sanitizers` pattern (a sanitizer-only metavar,
 * e.g. `$ESC($X)` with a name constraint on ESC) is evaluated against that
 * sanitizer's captures instead; constraints on sink metavars never filter
 * sanitizers. A metavar that appears only in a `sources` pattern (or in no
 * pattern) is never matched against anything (the loader emits a
 * warning-level lint error for this case; see `validateConstraintOps` in
 * loader.ts).
 *
 * `metavar` is a BARE name (`"DATA"`, not `"$DATA"`) — see the PHP note on
 * {@link PatternClause} for why that `$`-prefixed spelling is ambiguous in
 * php pattern text specifically.
 */
export interface MetavarConstraint {
  metavar: string;
  matches?: string;
  "is-not-literal"?: boolean;
  /**
   * FP tuning R2: the capture must not have one of these value shapes, as the
   * language executor defines them (`LanguageSupport.valueShapes`): `function` (a
   * lambda, a method reference) or `object` (an object creation of a type that is
   * not text — `new Command(id)`, but not `new String(bytes)`). SQL / command text
   * is never such a value. A language without the shape declared never vetoes.
   */
  "not-shape"?: ValueShape[];
  /**
   * The capture is an object whose declared type matches this regular expression (a
   * variable, a parameter, a field, `this`'s class; the executor's `receiverTypes`).
   * When the type cannot be read, the capture's own text must match instead — so
   * `account.setRole(r)` and `this.role = r` in `class UserAccount` qualify, while
   * `contact.role = r` with `VendorContact contact` does not.
   */
  "type-matches"?: string;
}

/** See {@link MetavarConstraint} `not-shape`. */
export type ValueShape = "function" | "object";
export const VALUE_SHAPES: readonly ValueShape[] = ["function", "object"];

/**
 * A keypath rule (Plan 10) over config documents (yaml / json / toml /
 * dockerfile; see keypath.ts for the path syntax). A hit is a value at `path`
 * satisfying every condition; regexes are case-insensitive. `absent: true`
 * reports a document with NO satisfying hit (at the document's line). Every
 * `also` clause must hold in the same document for anything to be reported.
 */
export interface KeypathClause {
  path: string;
  /** The scalar's unquoted text equals this value's string form (null: null / ~ / empty). */
  equals?: string | number | boolean | null;
  matches?: string;
  "not-matches"?: string;
  /** No ancestor key of the value matches (e.g. values under an OpenAPI `example`). */
  "trail-not-matches"?: string;
  /** The key the value sits under matches (for `**.*`-style paths). */
  "key-matches"?: string;
  absent?: boolean;
  also?: KeypathClause[];
  /** keypath-either entries only: the entry applies to these of the rule's languages. */
  languages?: LanguageId[];
  /** keypath-either entries only: the entry applies to files matching this case-insensitive regex. */
  "file-matches"?: string;
}

/** How a rule's findings are presented together (root-cause groups); presentation only. */
export interface RuleGroup {
  by: "project" | "file";
  title: string;
}

export interface Rule extends ContextOperators {
  /** Present this rule's findings under one root-cause group per project or per file. */
  group?: RuleGroup;
  /** A keypath rule (see KeypathClause); exclusive with pattern / pattern-either / taint / route. */
  keypath?: KeypathClause;
  /** Like pattern-either for keypath rules: any entry reports (a line reported once). */
  "keypath-either"?: KeypathClause[];
  /** Only files whose repo-relative path matches this case-insensitive regex are checked. */
  "file-matches"?: string;
  /**
   * False: a host-language rule that never runs on view code (a view language's
   * virtual code, e.g. route / controller rules on Razor views). Default true.
   */
  views?: boolean;
  /** A route rule (see RouteClause); exclusive with pattern / pattern-either / taint. */
  route?: RouteClause;
  /** A view rule: any of these clauses over a view file's spans (view languages only). */
  view?: ViewClause[];
  /**
   * PROJECT-level veto: when ANY scanned file contains a match of one of these
   * patterns (the rule's constraints applying to its captures), the rule
   * reports nothing anywhere — a global `app.use(csrf())` / security filter
   * chain makes every per-route finding moot.
   */
  "unless-project-contains"?: string[];
  /**
   * PROJECT-level precondition (Plan 12): the rule reports only when SOME
   * scanned file matches one of these patterns (constraints applying) — e.g.
   * "CSRF matters only when the app authenticates with cookies". A scan of a
   * subdirectory without that file reports nothing for the rule.
   */
  "if-project-contains"?: string[];
  id: string;
  severity: Severity;
  languages: LanguageId[];
  message: string;
  cwe?: string;
  owasp?: string;
  fix?: string;
  /** See the PHP note on {@link PatternClause}: `$NAME` here is always a
   * metavariable, in every language, including php. */
  pattern?: string;
  /**
   * Alternative to `pattern`: the rule matches wherever ANY entry matches (each
   * entry may carry its own `pattern-not`, applied to that entry only). A node
   * several entries match is reported once. Rule-level `pattern-not`,
   * `constraints` and `in-function` apply to every entry. Exactly one of
   * `pattern`, `pattern-either` and `taint` per rule.
   */
  "pattern-either"?: PatternClause[];
  "pattern-not"?: string;
  constraints?: MetavarConstraint[];
  "in-function"?: string;
  /**
   * Taint rules only. `false` keeps the pack-level `extends-sources` set out of
   * this rule: its OWN `taint.sources` are the whole source list. For a rule
   * whose sources are a different kind of untrusted data (archive entry names,
   * an uploaded file's name, an exception's text) than the request data the
   * pack shares. Absent or `true`: shared sources are merged in as usual.
   */
  "inherit-sources"?: boolean;
  taint?: TaintClause;
}

export interface RulePackFile {
  rules: Rule[];
  extendsSources?: {
    languages: LanguageId[];
    sources: PatternClause[];
  };
}

export interface RuleLintError {
  file: string;
  ruleId?: string;
  message: string;
  /**
   * Omitted (the default) means a hard error: the rule is invalid and dropped.
   * "warning" means the rule still loaded — e.g. a pattern that is nothing but
   * a bare metavariable (`pattern: $X`), which matches every AST node. Callers
   * that gate on lint errors (e.g. `scanx rules lint`) may choose to exclude
   * warnings from their exit code.
   */
  level?: "warning";
}
