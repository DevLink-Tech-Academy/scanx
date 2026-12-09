import type { LanguageId } from "@scanx-sec/parser";
// TYPE-ONLY (erased at emit): `ast.ts` imports `getLanguageSupport` at runtime,
// so a value import here would close a module cycle. `TsNode` is a type.
import type { TsNode } from "../ast.js";
import type { VirtualView } from "./view-types.js";

/**
 * How an executor addresses ONE child of a node it already matched by type.
 *
 * WHY IT EXISTS. `childForFieldName` is the natural way to name a child, and
 * every grammar this engine supported first (typescript, python, java, go,
 * php) assigns fields to the children an assignment spec needs. Two of the
 * grammars added in Plan 4 do not:
 *   - tree-sitter-c-sharp assigns NO field to either child of
 *     `variable_declarator` (`var x = f()`), although it uses "name"/"value"
 *     as field names elsewhere;
 *   - tree-sitter-kotlin defines NO FIELD NAMES AT ALL (verified by
 *     enumerating `fieldNameForId` over the whole grammar — the result is
 *     empty), so *every* `childForFieldName` call returns null for kotlin.
 * Without a second way to address a child, both grammars' variable
 * declarations would be permanently invisible to the taint engine's
 * variable-to-variable hop — silently, since a spec whose child lookup misses
 * is skipped rather than reported.
 *
 * The three forms, in order of preference:
 *   - `string` — a tree-sitter FIELD name (`childForFieldName`). The default,
 *     and what every pre-existing executor keeps using unchanged.
 *   - `{ childType }` — the FIRST NAMED CHILD of that node type. Preferred
 *     over an index when the grammar wraps the child in a distinctive node
 *     (C#'s `equals_value_clause`), because a node that simply lacks that
 *     child (`string x;` — a declarator with no initializer) then yields null
 *     and the taint walk skips it, instead of silently picking a sibling.
 *   - `{ namedIndex }` — a POSITION among the named children, for a grammar
 *     that distinguishes children by order alone. NEGATIVE values count from
 *     the end (`Array.prototype.at` semantics): kotlin's `property_declaration`
 *     puts an OPTIONAL `modifiers` child FIRST (`private val x = f()`), so
 *     only a from-the-end index addresses the initializer in both shapes.
 *
 * Resolution lives in ONE generic, data-driven helper (`selectChild` in
 * ast.ts): no node type, field name or index is named outside an executor.
 */
export type ChildSelector = string | { childType: string } | { namedIndex: number };

/**
 * How an executor addresses a child SEVERAL levels down: a single
 * {@link ChildSelector}, or an ARRAY of them applied stepwise (each selector
 * resolves against the child the previous one produced).
 *
 * WHY IT EXISTS. {@link ChildSelector} addresses ONE level, which is all the
 * first six grammars need: every one of them hangs a call's argument list and a
 * function's parameter list directly off the call/function node. tree-sitter
 * kotlin does not — `db.rawQuery(q, null)` parses as
 * `call_expression[<callee>, call_suffix[value_arguments[...]]]`, so the
 * argument list is TWO levels down and no single selector of any of the three
 * forms reaches it. Before this existed, kotlin's `callSpecs` had to be dropped
 * outright (`[]`), which cost the whole interprocedural half of kotlin
 * analysis: no call-argument seeds, no parameter summaries, no cross-function
 * flows.
 *
 * A BARE SELECTOR IS STILL A SELECTOR PATH, so every executor written before
 * this type existed is unchanged — and unchanged BYTE FOR BYTE in behaviour,
 * because `selectPath` delegates a non-array path straight to `selectChild`.
 *
 * Resolution ({@link import("../ast.js").selectPath}) is NULL-PROPAGATING: a
 * path that misses at any step yields null, exactly as a single missing child
 * does, and the caller (taint walk, summary collector, parameter binder) skips
 * the node. An EMPTY array yields null too rather than the node itself — a path
 * that names no child has not found one, and returning the input would hand a
 * caller the call node where it asked for the argument list.
 */
export type SelectorPath = ChildSelector | ChildSelector[];

/**
 * How to reach the two sides of an assignment-shaped node in a given
 * language's grammar, consumed by the taint engine (Task 7) to follow
 * variable-to-variable hops. A bare string is a field name, so every executor
 * written before {@link ChildSelector} existed is unchanged.
 *
 * Both sides are {@link SelectorPath}s (E2, ruby spec §6.2). Every reader
 * resolves them with `selectPath`, which hands a BARE selector to
 * `selectChild` unchanged, so an executor whose selectors are bare behaves
 * exactly as before.
 *
 * A NESTED-SCOPE TARGET. When a PATH lhs lands inside a node of one of the
 * executor's `functionNodeTypes` below the matched node (ruby:
 * `{ types: ["call"], lhs: ["block", "parameters"], rhs: "receiver" }` — a
 * block's parameters hold what the call's receiver holds), the binding belongs
 * to THAT scope, not the one holding the matched node: the taint walk binds
 * the names when it enters the innermost such scope, as declarations of it
 * (they shadow an outer name inside it and revert on leaving it), and a
 * missing rhs binds them clean rather than skipping. A bare lhs is a direct
 * child and never a nested-scope target.
 */
export interface AssignmentSpec {
  types: readonly string[];
  lhs: SelectorPath;
  rhs: SelectorPath;
  /**
   * True when this construct DECLARES a new binding in the current function
   * scope (`const x = …`, Go `:=`, a Kotlin `val`, and — because a Python or PHP
   * closure's assignment creates a local unless `nonlocal`/`use (&$x)` — every
   * assignment there). A nested function body is a scope for the taint walk:
   * on leaving it, DECLARED names are restored to their outer state while a
   * plain assignment to an outer variable (a callback writing `cmd = …`) carries
   * out. Absent = plain assignment.
   */
  declares?: boolean;
}

/**
 * How to reach the callee and the argument list of a call-shaped node in a
 * given language's grammar. Both are {@link SelectorPath}s, so a grammar that
 * nests the argument list below an intermediate node (kotlin's `call_suffix`)
 * is expressible; a bare field name keeps working unchanged.
 */
export interface CallSpec {
  types: readonly string[];
  calleeField: SelectorPath;
  argsField: SelectorPath;
}

/**
 * A sub-position INSIDE a destructuring pattern whose identifiers are READ
 * rather than bound — default-value expressions and computed keys in TS,
 * subscript/attribute targets in Python. The taint engine must not treat these
 * as names the pattern binds (binding them would also *clear* them on a clean
 * right-hand side, silently killing taint on a variable the pattern only reads).
 *
 * `field` names the child whose subtree is the read side (its siblings still
 * bind); omitting `field` means the node's WHOLE subtree is read context.
 */
export interface PatternReadSpec {
  types: readonly string[];
  field?: string;
}

/**
 * Field names for an import-statement-shaped node in a given language's
 * grammar.
 */
export interface ImportSpec {
  types: readonly string[];
  specifierField: string;
}

/**
 * How to find the ANNOTATIONS a function parameter carries, and how to read
 * each one's name — the grammar half of a `{ param-annotation: N }` taint
 * source clause (schema.ts's {@link import("../schema.js").ParamAnnotationClause}).
 *
 * `annotationNodeTypes` lists every node type an annotation can parse as in
 * this grammar; tree-sitter-java, for instance, uses TWO — `marker_annotation`
 * for `@RequestParam` and `annotation` for `@RequestParam("q")` — and a spec
 * that named only one would silently miss half of real Spring code.
 *
 * `nameSelector` addresses the annotation's own NAME node from the annotation
 * node (a {@link SelectorPath}, so a grammar that nests it is expressible).
 * Its `text` is what a rule's bare annotation name is compared against, so it
 * must resolve to the name itself and never to an argument: java's `name`
 * field yields `RequestParam` for both shapes, while a generic "first
 * identifier descendant" guess would return `value` for
 * `@PathVariable(value = "id")`.
 *
 * SEARCH SCOPE IS THE PARAMETER SUBTREE, and that is load-bearing rather than
 * incidental: a method-level annotation (`@RequestMapping("/x")`) hangs off the
 * METHOD node, a sibling of its parameter list, so scoping the search to one
 * parameter excludes it structurally — no node type or field name is needed in
 * the engine to tell the two apart. The cost is a deliberate
 * over-approximation in the other direction: an annotation nested inside
 * another annotation's arguments (`@Foo(@Bar)`) is attributed to the parameter
 * too.
 *
 * Absent => the language supports no parameter-annotation sources; a rule using
 * one for that language is warned about at load and is simply inert there.
 */
/**
 * Route-handler parameters as taint sources (Plan 12): which parameters of a
 * route handler (Plan 9 route model) a framework binds from the request. Every
 * parameter of a handler is a source unless its (normalised) type, one of its
 * annotations, its default value or its name marks it framework-injected.
 */
export interface HandlerParamSourceSpec {
  /** Node types of one parameter inside the executor's `paramsField`. */
  paramTypes: readonly string[];
  /** The parameter's type node (its text is normalised: generics, `?`, `[]` and qualifiers stripped). */
  typeSelector: SelectorPath;
  /** The parameter's default value node, when the grammar has one. */
  defaultSelector?: SelectorPath;
  /** Annotation / attribute node types, searched inside the parameter. */
  annotationTypes: readonly string[];
  /** The annotation's name node, from an annotation node. */
  annotationName: SelectorPath;
  /** Sibling node types that hold the annotations of the parameter right after them (kotlin `parameter_modifiers`). */
  precedingAnnotationTypes?: readonly string[];
  excludeTypes: RegExp;
  /**
   * Optional (FP tuning R1): the element types of a container parameter type whose
   * elements are what the framework binds (`List<Short>`, `Optional<Long>`,
   * `Set<UUID>`), normalised like the parameter's own type; null when the type is
   * not such a container. A container all of whose elements `excludeTypes` matches
   * is excluded too. Type-argument syntax is a grammar fact, so it lives here.
   */
  elementTypes?: (typeNode: TsNode) => readonly string[] | null;
  /**
   * Optional (FP tuning review I1): RAW parameter type text that is a payload even
   * though its element type is excluded — a byte / char array (`byte[] body`,
   * `List<Character>`) carries arbitrary request bytes or text.
   */
  payloadTypeText?: RegExp;
  /**
   * Optional (FP tuning): normalised parameter types that are never a project
   * enumeration (text, containers, request DTOs). A request-bound parameter of any
   * OTHER plain type may be an enum the framework binds — a closed set of constants,
   * no injection payload — which only the cross-file pass can confirm.
   */
  textTypes?: RegExp;
  /** A parameter type written as a plain (possibly qualified) name, not generic or an array (`textTypes` companion). */
  plainType?: RegExp;
  excludeAnnotations: readonly string[];
  excludeDefaults?: RegExp;
  excludeNames?: RegExp;
  /** Tested against the parameter's RAW type text (FastAPI `Annotated[T, Depends(...)]`). */
  excludeTypeText?: RegExp;
  /**
   * Binding annotations (`[FromQuery]`, `[FromBody]`...): a parameter carrying one
   * is a source in ANY function, not only in a route handler the route model knows.
   */
  bindingAnnotations?: readonly string[];
}

export interface ParamAnnotationSpec {
  annotationNodeTypes: readonly string[];
  nameSelector: SelectorPath;
}

/**
 * Pattern text wrapped into something the grammar can actually parse, plus the
 * span the pattern's own text occupies inside it.
 *
 * THE WRAPPER DECLARES THE SPAN; the engine never derives it. A wrapper is
 * free to NORMALISE the text it embeds — trimming surrounding whitespace is the
 * common case, since a YAML block scalar (`pattern: |`) hands `compilePattern`
 * a trailing newline — and only the wrapper knows what it actually embedded.
 * Deriving the span as `offset + patternText.length` instead would make padded
 * pattern text point at a span no node can equal, which for a wrapper with a
 * whole-body fallback (see {@link PatternWrapper.unwrap}) silently yields the
 * WRONG root rather than a reported failure.
 *
 * Both indices are into `source` in JS string units (what web-tree-sitter
 * reports as `node.startIndex` for a string input), so a non-ASCII prelude
 * still lines up. `patternEnd` is exclusive.
 */
export interface WrappedPattern {
  /** the full compilation unit handed to the parser */
  source: string;
  /** index in `source` at which the embedded pattern text begins */
  patternStart: number;
  /** index in `source` just past the end of the embedded pattern text */
  patternEnd: number;
}

/**
 * For a language whose grammar cannot parse a bare pattern snippet the way it
 * appears in real code, the executor's recipe for parsing it anyway.
 *
 * WHY THIS EXISTS. `compilePattern` parses a rule's pattern text on its own and
 * matches the resulting node against nodes of real scanned files. That only
 * works when the standalone parse yields the SAME node type real code does.
 * Go breaks this: `exec.Command($DATA)` at file scope is not a legal Go
 * statement, and the grammar's error recovery guesses
 * `type_conversion_expression`, while the identical call inside a function is a
 * `call_expression`. The two can never be equal, so every such pattern would
 * silently match nothing — no error, no warning (verified in task-1-report.md).
 *
 * A language without this hook is untouched: `compilePattern` keeps its
 * original parse-then-unwrap-generic-wrappers behaviour exactly.
 *
 * Both halves are OWNED BY THE EXECUTOR: the wrapper text and the descent to
 * the pattern's own root are language facts and must not leak into
 * `pattern.ts`.
 *
 * Both methods are PURE and MUST NEVER THROW (same contract as
 * {@link LanguageSupport.resolveImport}): a rule pattern is untrusted input,
 * and a wrapper that threw would abort a whole scan over one bad rule. Report
 * "this pattern does not work here" by returning null from `unwrap`.
 * `compilePattern` defends against a broken executor anyway — it catches, frees
 * the parse tree and reports the pattern as uncompilable — but that is a
 * backstop, not a licence.
 */
export interface PatternWrapper {
  /**
   * Wraps (already sentinel-substituted) pattern text into a compilation unit,
   * declaring where the embedded text ended up. May normalise the text it
   * embeds (e.g. trim surrounding whitespace) as long as the returned span
   * describes what was actually embedded. Pure; never throws.
   */
  wrap(patternText: string): WrappedPattern;
  /**
   * Locates the pattern's own root node inside the wrapped parse.
   * `start`/`end` are the span the wrapper declared in {@link WrappedPattern}
   * (`patternStart` .. `patternEnd`), never a span the engine computed.
   * Returns null when the pattern did not round-trip through the wrapper,
   * which `compilePattern` reports exactly as an unparseable pattern (null) —
   * never as a silently wrong root. Pure; never throws.
   */
  unwrap(wrappedRoot: TsNode, start: number, end: number): TsNode | null;
}

/**
 * A wrapper for DECLARATION-LEVEL pattern text — an annotation / attribute
 * on its own (`@CrossOrigin(origins = "*")`, `[IgnoreAntiforgeryToken]`) —
 * that the primary parse either rejects or, worse, accepts as something else
 * (csharp reads `[X]` inside a method body as a collection expression, so a
 * parse-failure fallback would never trigger). `when` is tested against the
 * trimmed, sentinel-substituted pattern text; a matching entry is tried
 * BEFORE the primary path, and one that does not round-trip falls through
 * to it. Build entries with `spanWrapper` (span-wrapper.ts).
 */
export interface DeclarationWrapper extends PatternWrapper {
  when: RegExp;
}

/**
 * A config DOCUMENT (Plan 10): the language-neutral tree keypath rules walk.
 * Config executors build it from their CST (yaml/json/toml) or from source
 * text (dockerfile). `line` is 1-based: a value's own first line.
 */
export type DocNode =
  | { kind: "map"; line: number; entries: DocEntry[] }
  | { kind: "list"; line: number; items: DocNode[] }
  | { kind: "scalar"; line: number; value: string };
/** One map entry: its key text (unquoted) and the line the key is on. */
export interface DocEntry { key: string; line: number; value: DocNode }

/**
 * THE per-language executor contract. All language-specific knowledge lives
 * in one module per language; generic engine code must consult
 * `getLanguageSupport` and may NOT inline language specifics.
 */
/**
 * One decorator / annotation / attribute on a handler (Plan 9 route model),
 * as the executor reads it: its bare name (last identifier segment), its
 * arguments (keyword ones keyed), and whether it sits on the enclosing CLASS
 * rather than on the function itself. `guardOnly` marks a pseudo-decoration
 * that only ever acts as a guard (FastAPI `Depends(get_user)` parameters).
 */
export interface Decoration {
  name: string;
  args: { key: string | null; node: TsNode }[];
  fromClass: boolean;
  guardOnly?: boolean;
}

/** One class as `LanguageSupport.classTable` reports it: plain data, kept in the file's facts. */
export interface ClassFact {
  name: string;
  bases: string[];
  decorations: string[];
  /** FP tuning: the type is an enumeration (a closed set of constants the code declares). */
  enum?: boolean;
}

/**
 * Grammar facts for per-function call summaries (FP tuning R4a / R4 / R5 / G1);
 * see `LanguageSupport.callSummaries` and callsum.ts. Every list is node types of
 * the executor's grammar; every regular expression matches a callee NAME (the
 * identifier `calleeName` reports for a call).
 */
export interface CallSummarySpec {
  /** A `return` statement; its first named child is the returned value. */
  returnTypes: readonly string[];
  /** A `throw` statement: a guard's failure exit. */
  throwTypes: readonly string[];
  /** The field holding a function unit's body (absent body: a declaration, summarized as unknown). */
  bodyField: string;
  /** An `if` statement and the fields of its condition and branches. */
  ifTypes: readonly string[];
  ifFields: { condition: string; consequence: string; alternative: string };
  /** Single-child wrappers around a condition (`( ... )`). */
  wrapperTypes: readonly string[];
  /** A logical negation (`!x`): its node types, operator field and operator text. */
  negation: { types: readonly string[]; operatorField: string; operator: string };
  /** Logical `||` / `&&`: node types, operator field and operator texts (operands: first and last named child). */
  logical: { types: readonly string[]; operatorField: string; or: string; and: string };
  /** Loops binding each element to a name (`for (T x : xs)`): `x` holds what `xs` holds. */
  loopBindings?: readonly { types: readonly string[]; name: string; value: string }[];
  /** Statement blocks: a guard clears a name until the end of the block holding it. */
  blockTypes: readonly string[];
  /**
   * Statements that always run to completion in order when they sit directly in a
   * function body (an expression statement, a local declaration): only an assignment
   * in one of them REPLACES what a name holds in a call summary; anywhere else (a
   * branch, a loop, a switch, a try) it adds to it.
   */
  straightStatements: readonly string[];
  /** A statement whose only child is a call: a call in STATEMENT position. */
  statementTypes: readonly string[];
  /**
   * A try statement: a guard inside its body whose every catch clause throws or
   * returns protects the code AFTER the try too (the failure leaves the function).
   */
  tryTypes?: readonly string[];
  catchTypes?: readonly string[];
  /** Calls whose result is a constant-allow-list check of their argument (`ALLOWED.contains(x)`). */
  allowChecks: RegExp;
  /** Calls whose result is a pattern check of their receiver (`x.matches(RE)`). */
  patternChecks: RegExp;
  /**
   * Calls that parse their argument into a closed set and throw otherwise
   * (`Integer.parseInt(x)`, `UUID.fromString(x)`), on a receiver matching
   * `parseReceivers` (platform types). On any other type (`Kind.valueOf(x)`) the call is
   * a check only when the project declares that type as an enum (decided across files).
   */
  parseChecks: RegExp;
  parseReceivers: RegExp;
  /** A receiver that may name a type whose `valueOf` parses into an enum (`Kind`, `a.b.Kind`). */
  enumReceiver: RegExp;
  /** Receiver text naming a constant (`ALLOWED`, `Catalog.TABLES`). */
  constantReceiver: RegExp;
  /**
   * Calls building a collection (`Set.of("a", "b")`, `new HashSet<>(List.of(...))`'s inner
   * call): a constant's initializer may consist of these, constants and literals only.
   */
  constantFactories: RegExp;
  /** The subset of `constantFactories` whose result cannot be changed (`Set.of`, `Map.ofEntries`). */
  immutableFactories: RegExp;
  /** Calls that change a collection (`put`, `add`, `remove`, `clear`). */
  mutatingCalls: RegExp;
  /**
   * Calls that only READ their receiver and arguments (`map.get(k)`, `s.trim()`,
   * `list.contains(x)`): they change no object. Any other call may change its receiver
   * and its object arguments with what the others hold (`sb.append(p)`, `addWhere(sb, p)`).
   */
  readOnlyCalls: RegExp;
  /**
   * The same-file field `name` visible from `at` (an enclosing class's), with its
   * modifiers and initializer; null when it is not one (a local, another file's).
   */
  fieldDeclaration(name: string, at: TsNode): { modifiers: readonly string[]; init: TsNode | null } | null;
  /** Modifier texts: a static final constant, and one no other file can reach. */
  constantModifiers: { static: string; final: string; private: string };
  /** The text a string literal denotes (escapes resolved), or null (not a plain string literal). */
  stringValue(literal: TsNode): string | null;
  /**
   * Characters a pattern guard (`x.matches("[a-z_]+")`) may admit and still vet an
   * identifier: anything else (a quote, a space, `;`, `/`, `:`) and it vets nothing.
   */
  patternSafeChars: RegExp;
  /** A unit a subclass may override (not private / static / final, in an extensible class). */
  overridable(unit: TsNode): boolean;
  /** Compound assignments (`s += p`) add to the name instead of replacing it. */
  assignOperator: { types: readonly string[]; field: string; plain: string };
  /** Element writes (`parts[1] = p`): the array is the node's first named child. */
  indexAccessTypes: readonly string[];
  /** Loops: a guard check under one runs zero or more times. */
  loopTypes: readonly string[];
  /** Branching constructs other than `if` (a switch, a catch / finally clause): a guard under one is conditional. */
  branchTypes: readonly string[];
  /** Calls whose result classifies an address as private / loopback / link-local (an egress check). */
  egressChecks: RegExp;
  /** Calls on a constant receiver whose result is a stored value, never the key (`TABLES.get(slug)`). */
  constantLookups: RegExp;
  /**
   * Calls that READ STORED DATA (a database / repository lookup: `jdbc.query(...)`,
   * `repo.findByCode(c)`, `repo.getUserById(id)`): their result is what the store
   * holds, not their arguments. Consulted by a rule with `taint.lookups`; overridden
   * by `sast.lookupCalls`.
   */
  lookupCalls: RegExp;
}

/**
 * How a method call's RECEIVER type is read (FP tuning: linker receiver
 * narrowing). The cross-file linker resolves calls by name; when the receiver's
 * declared type is known (`this`, a field, a local, a parameter, or a class name
 * for a static call) candidates are narrowed to that class and its hierarchy.
 */
export interface ReceiverTypeSpec {
  /** Call node types (per `callSpecs`) that can have a receiver, and its field. */
  callTypes: readonly string[];
  receiverField: string;
  /** Receiver node types meaning "this object" (`this`, `super`). */
  selfTypes: readonly string[];
  /** Receiver node types that are a plain name (`repo`, `Catalog`). */
  nameTypes: readonly string[];
  /** A receiver name with no declaration that matches this names a type (a static call: `Catalog.find(x)`). */
  typeName: RegExp;
  /**
   * Platform / library types no project declares (`String`, `List`, `Logger`): a call on
   * one never resolves to project code, so the taint walk records no cross-file
   * condition for it (an optimisation only — such a condition could never be cut).
   */
  libraryTypes?: RegExp;
  /** The simple name of the class enclosing `n`, or null. */
  enclosingClass(n: TsNode): string | null;
  /** The declared simple type name of variable `name` as seen from `at` (local, parameter, field), or null. */
  declaredType(name: string, at: TsNode): string | null;
}

/**
 * A route REGISTERED BY A CALL (express `app.post(path, ...mw, handler)`, gin,
 * net/http, Laravel `Route::post`, ASP.NET minimal APIs). Pure data: which
 * call node types, where the method name / receiver / arguments sit, and which
 * method names register which HTTP methods. The path is the `pathArg`-th
 * argument and must be a string literal; the handler is the LAST argument.
 */
export interface CallRouteSpec {
  kind: "call";
  framework: string;
  types: readonly string[];
  methodSelector: SelectorPath;
  receiverSelector?: SelectorPath;
  /** Regex the receiver text must match (omitted: any receiver). */
  receiver?: string;
  argsSelector: SelectorPath;
  /** Registration method name -> HTTP methods (`["ANY"]` = every method). */
  methods: Record<string, string[]>;
  pathArg?: number;
  minArgs?: number;
  /** Arguments between the path and the handler are guards (middleware). */
  middleGuards?: boolean;
  /**
   * A method on the SAME receiver that installs middleware for the routes
   * registered after it (express `app.use([path,] ...mw)`): its arguments are
   * guards of every later route on that receiver whose path starts with the
   * optional leading path argument.
   */
  scopeGuardMethod?: string;
  /** Scope middleware is recorded by each argument's identity (see the "arg-guard" op):
   *  `$app->add(new AuthMiddleware())` -> AuthMiddleware, not `new AuthMiddleware`. */
  scopeGuardIdentity?: boolean;
  /** Calls WRAPPING the handler argument are guards (go `auth(handler)`); names listed in `ignoreWrappers` are not. */
  wrapperGuards?: boolean;
  ignoreWrappers?: readonly string[];
  /** net/http (Go 1.22): a path written `"POST /items"` carries its method. */
  pathMethodPrefix?: boolean;
  /** Route groups whose prefix and guards reach their member routes (see {@link RouteGroupSpec}). */
  groups?: RouteGroupSpec;
  /** Calls chained ON the registration (`->middleware('auth')`, `.RequireAuthorization()`, `.Methods("POST")`). */
  chain?: {
    types: readonly string[];
    nameSelector: SelectorPath;
    argsSelector: SelectorPath;
    /** chained method name -> "guard" (its string args, or its own name with none) |
     *  "named-guard" (its own name plus its string args: `.RequireRateLimiting("login")`) |
     *  "arg-guard" (each argument's identity — a `new X()` class name, a variable or
     *  `X::class` name, a string — never its own name: Slim `->add(new AuthMiddleware())`) | "methods" */
    ops: Record<string, "guard" | "named-guard" | "arg-guard" | "methods">;
  };
}

/**
 * A route GROUP: a call whose path prefix and guards reach a set of member
 * registrations. `members: "receiver"` — the group is assigned to a variable
 * and the registrations ON that variable join it (gin
 * `admin := r.Group("/admin", mw)`, asp.net
 * `var api = app.MapGroup("/api").RequireAuthorization()`); groups nest through
 * their own receiver. `members: "closure"` — the registrations inside the
 * group call's function argument join it (laravel
 * `Route::middleware('auth')->prefix('x')->group(function () { ... })`).
 * The group call's own arguments give a leading string prefix, option-array
 * entries (`['middleware' => 'auth']`, by `guardKeys` / `prefixKeys`) and, for
 * receiver groups, middleware; calls chained onto or into it are read by `ops`.
 */
export interface RouteGroupSpec {
  members: "receiver" | "closure";
  types: readonly string[];
  nameSelector: SelectorPath;
  argsSelector: SelectorPath;
  /** Where the group call's receiver sits (receiver groups nest through it). */
  receiverSelector?: SelectorPath;
  /** Method names that create a group. */
  methods: readonly string[];
  /** Chained call name -> "guard" (its string args, else its own name) | "named-guard" (its own
   *  name plus its string args) | "arg-guard" (each argument's identity) | "prefix" (its string arg). */
  ops?: Record<string, "guard" | "named-guard" | "arg-guard" | "prefix">;
  guardKeys?: readonly string[];
  prefixKeys?: readonly string[];
}

/**
 * A route DECLARED BY A DECORATION on the handler (Flask/FastAPI/Django view
 * decorators, Spring mappings, ASP.NET [Http*]). Every other decoration on the
 * handler or its class is a guard.
 */
export interface DecoratedRouteSpec {
  kind: "decorated";
  framework: string;
  /** Route decoration name -> default HTTP methods. */
  routes: Record<string, string[]>;
  /** Keyword args whose value lists the HTTP methods (a leading positional LIST does too). */
  methodsKeys?: readonly string[];
  /** Keyword args holding the path (else the first positional string). */
  pathKeys?: readonly string[];
  /** Class-level decorations whose path prefixes the method's (Spring @RequestMapping). */
  prefixDecorations?: readonly string[];
  /**
   * Convention-routed handlers (ASP.NET MVC `{controller}/{action}`): a function
   * with no route decoration that the executor's `conventionalRoute` accepts is a
   * route with these methods, unless it carries one of `skipDecorations` (Plan 13).
   */
  conventional?: { methods: readonly string[]; skipDecorations?: readonly string[] };
  /**
   * Methods of a route that accepts any verb: a method-level `prefixDecorations`
   * entry with no route decoration (ASP.NET `[Route("x")]` alone). Unset: such a
   * method is not a route by that decoration (Plan 13).
   */
  anyVerbMethods?: readonly string[];
  /** Route decorations whose positional arguments are the HTTP methods, not a path (ASP.NET `[AcceptVerbs]`). */
  methodArgDecorations?: readonly string[];
}

export type RouteSpec = CallRouteSpec | DecoratedRouteSpec;

/**
 * A view a host-language file renders (controller -> view linking). Plain data,
 * kept in the file's facts: the view name as written (or the action's name), the
 * controller and area it is looked up under, or (`page`) the exact view file of a
 * page model. Resolved to view files by the view executors' `renderTargets`.
 */
export interface ViewRender {
  view: string;
  controller?: string;
  area?: string | null;
  page?: boolean;
}

/**
 * Where a host file renders a view, as its executor reads it (CST nodes: consumed
 * while the tree is alive). The model is tainted when a tainted value reaches one
 * of the call's `argIndexes`, when one of the `handlers` (whose parameters are
 * request-bound) assigns a tainted value to an outer name, or when `bound`
 * (the framework binds request data into the model itself).
 */
export interface ViewRenderSite {
  render: ViewRender;
  /** 1-based line of the render call / page model class. */
  line: number;
  call?: TsNode;
  argIndexes?: number[];
  handlers?: TsNode[];
  bound?: boolean;
}

export interface LanguageSupport {
  /**
   * Member-access node types (`a.b`, `$a->b`): in every supported grammar the
   * object is the node's FIRST named child. Consulted by `taint.field-reads-clean` (Plan 13).
   */
  memberAccessTypes?: readonly string[];
  /**
   * Optional (ruby Task 8a). Child positions that only NAME something — a LEAF
   * there is never a read of a same-spelled variable, so the taint walk does not
   * match it against tainted names (ruby: a `call`'s `method`, so `Foo.x(...)`
   * and `obj.x` do not read a tainted local `x`). A non-leaf child is ignored.
   * Absent = every identifier leaf is a potential read (every other executor:
   * there a member name is a distinct node type the leaf keying still matches —
   * the documented leaf-text imprecision — or the callee is itself a variable).
   */
  nameOnlyChildren?: readonly { types: readonly string[]; field: SelectorPath }[];
  /**
   * Convention routing (see `DecoratedRouteSpec.conventional`): the conventional
   * path of `unit` when it is an action by the framework's naming convention, else null.
   */
  conventionalRoute?: (unit: TsNode) => { path: string } | null;
  /**
   * Cross-file inheritance of class-level route guards (Plan 13). `classTable`:
   * the file's classes with their base-type names and class-level decoration
   * names. `externalBase`: for a handler unit, the base type its class chain
   * reaches that is NOT declared in this file (resolved across files later), else null.
   */
  classTable?: (root: TsNode) => ClassFact[];
  externalBase?: (unit: TsNode) => string | null;
  /** languages this executor serves */
  ids: LanguageId[];
  functionNodeTypes: readonly string[];
  /** node types that name a declaration when no "name" field is present */
  identifierNodeTypes: readonly string[];
  /** consumed by the taint engine (Task 7) */
  assignmentSpecs: AssignmentSpec[];
  /** LHS node types that bind multiple names (destructuring patterns). */
  destructurePatternTypes: readonly string[];
  /** Leaf node types that bind a name inside patterns and parameter lists. */
  bindingIdentifierTypes: readonly string[];
  /** Sub-positions inside a pattern whose identifiers are reads, not bindings. */
  patternReadSpecs: PatternReadSpec[];
  /** Node types of literal values, for the is-not-literal constraint. */
  literalNodeTypes: readonly string[];
  /**
   * Optional (E1). Operands a node of these types stands for but does not
   * contain (ruby: a heredoc's body follows its statement). The taint walk
   * inspects `resolve(n)` wherever it inspects `n`. Pure; never throws; null =
   * nothing detached. When `n`'s type is also a literal type, only identifier
   * leaves under the resolved operand count as reads (the rest is its text).
   */
  detachedOperands?: { types: readonly string[]; resolve(n: TsNode): TsNode | null };
  /**
   * Optional (ruby Task 8a). SCOPE GATES: node types whose body sees NONE of the
   * enclosing locals and leaks none of its own (ruby `def`, `class`, `module`).
   * The taint walk otherwise treats a nested `functionNodeTypes` body as a
   * closure (it reads outer names; only DECLARED names revert on leaving it),
   * which is right for a lambda or a block and wrong for a gate. On entering a
   * gate (other than the unit being walked) every name is hidden, on leaving it
   * the names revert to their state at entry — except a name `crosses` matches:
   * one that is not a local at all (instance / global variables, constants),
   * visible and written through gates as before. A gate type need not be a
   * function type. Absent = no gates (every other executor: a nested function
   * there is a closure, and its locals are `declares` assignments).
   * `crosses` is tested once per name against a copy WITHOUT the `g` / `y`
   * flags (`test` on those is stateful through `lastIndex`), so any flags are safe.
   */
  scopeGates?: { types: readonly string[]; crosses?: RegExp };
  /** How to reach a function node's parameter list — a field name in most
   * grammars, a {@link SelectorPath} where that is not enough. */
  paramsField: SelectorPath;
  /**
   * Optional. How annotations attach to a parameter in this grammar, for
   * `{ param-annotation: N }` taint sources (see {@link ParamAnnotationSpec}).
   * Absent for every language whose ecosystem has no such convention, and
   * absence is the inert case, never an error.
   */
  paramAnnotationSpec?: ParamAnnotationSpec;
  /** Optional (Plan 12): how an address-of argument looks (`&x`), for out-argument sources. */
  addressOf?: { types: readonly string[]; operator: string; operandSelector: SelectorPath };
  /**
   * Optional (FP tuning R6): arity facts for the cross-file linker, which otherwise
   * resolves calls by name only. A unit whose parameter list holds only
   * `paramTypes` children (comments aside) gets a parameter count, a
   * `varargsParamTypes` one among them makes it variadic, and every call gets an
   * argument count; the linker drops same-name candidates whose arity cannot accept
   * the call. Absent (or a parameter of another type: a lambda's inferred
   * parameters) => arity unknown, every candidate stays.
   */
  arity?: { paramTypes: readonly string[]; varargsParamTypes: readonly string[] };
  /**
   * Optional (FP tuning R3 / R4c): sub-expressions whose VALUE never becomes the
   * enclosing expression's value, so a tainted name read there taints nothing: a
   * ternary's condition (`p != null ? " AND x = ?" : ""`), a comparison / logical
   * operator or an `instanceof` (the result is a boolean), a call returning a boolean
   * (`p.isEmpty()`, `a.equals(b)`) or a size / count (`list.size()`, `countRows(p)`).
   * The branch values of a ternary still propagate. A rule with
   * `taint.scalar-taint: true` ignores all of this. Absent => everything propagates.
   */
  nonValuePositions?: {
    /** The child under `field` of these node types (a ternary's condition). */
    fields?: readonly { types: readonly string[]; field: string }[];
    /** These node types, when their `operatorField` text is one of `operators` (every operator when both are absent). */
    operators?: readonly { types: readonly string[]; operatorField?: string; operators?: readonly string[] }[];
    /** Calls (per `callSpecs`) whose callee name matches: the result is a boolean (library names: `equals`, `isEmpty`). */
    booleanCalls?: RegExp;
    /**
     * Calls whose callee name only SUGGESTS a boolean (`isValid`, `hasRole`): trusted
     * when the call has no arguments or the tainted read is an argument, never for a
     * tainted receiver with arguments (a project method may build text).
     */
    booleanNameHeuristic?: RegExp;
    /** Calls whose callee name matches: the result is a size / count. */
    sizeCalls?: RegExp;
    /** The call's receiver (object) field, for `booleanNameHeuristic`. */
    receiverField?: string;
    /**
     * Calls whose ARGUMENTS only ever build what is thrown, never what is returned
     * (`opt.orElseThrow(() -> new NotFound("no " + id))`): the receiver still carries
     * the value, the arguments do not (FP tuning R4).
     */
    thrownArgCalls?: RegExp;
  };
  /**
   * Optional (FP tuning R2): what the `not-shape` constraint's value shapes are in
   * this grammar. `function`: node types of a function VALUE (lambda, method
   * reference). `object`: object-creation node types, their type node, and the
   * types whose instances ARE text (`new String(bytes)`, `new StringBuilder(s)`),
   * which are not vetoed. Absent shapes never veto.
   */
  valueShapes?: {
    function?: readonly string[];
    object?: { types: readonly string[]; typeSelector: SelectorPath; textTypes: RegExp };
  };
  /**
   * Optional (FP tuning R4 / R5 / G1): the grammar facts behind per-function CALL
   * SUMMARIES (callsum.ts) — which parameters reach a returned value, which a
   * function checks against a constant allow-list or an egress (private-address)
   * check and throws on failure (a GUARD), and the declared types the linker
   * narrows a call's receiver by. Absent => no summaries: every call keeps the
   * conservative "its result carries its arguments" behaviour.
   */
  callSummaries?: CallSummarySpec;
  /** Optional (FP tuning): a call's receiver type, for linker narrowing (see {@link ReceiverTypeSpec}). */
  receiverTypes?: ReceiverTypeSpec;
  /** Optional: route-handler parameters as taint sources (see {@link HandlerParamSourceSpec}). */
  handlerParamSources?: HandlerParamSourceSpec;
  callSpecs: CallSpec[];
  /**
   * Optional. How to reach the node that NAMES a function unit, for a grammar
   * where the cross-grammar "name" FIELD convention does not hold.
   *
   * `unitNames` (ast.ts) resolves a unit's callable names from that field,
   * which every grammar but one assigns — so this is absent for six of the
   * seven executors and, being absent, changes nothing about them. It exists
   * for tree-sitter-kotlin, which defines NO field names at all (see
   * kotlin.ts): without it every kotlin function summarizes ANONYMOUSLY, the
   * linker's unique-name index cannot see it, and no cross-function flow can
   * ever resolve — silently, since an unresolvable callee name is a normal,
   * unwarned outcome there.
   *
   * WHY NOT A GENERIC "first identifier child" FALLBACK. That is what
   * `enclosingFunctionName` does, and it is safe there because a wrong answer
   * only mislabels a trace step. Here a wrong answer enters a NAME INDEX the
   * linker resolves calls against. In the TS grammar an arrow function written
   * `x => f(x)` has an `identifier` as its first named child — its PARAMETER —
   * so a blanket fallback would index every such arrow under its parameter's
   * name and fabricate links. The executor declares the shape or gets nothing.
   */
  unitNameSelector?: SelectorPath;
  importSpecs: ImportSpec[];
  /** Callee identifier texts that perform a dynamic module import (e.g. require). */
  requireCalleeNames: readonly string[];
  /**
   * Resolve an import specifier to a repo-relative forward-slash path from
   * `files`, or null (opaque boundary). Pure; never throws.
   */
  resolveImport(specifier: string, fromFile: string, files: ReadonlySet<string>): string | null;
  /**
   * Optional. Matches the BASENAME of a file this language's ecosystem names as
   * test code by convention (`*_test.go`, `FooTest.java`, `a.spec.ts`). The sast
   * analyzer skips such files while `sast.skipTests` is on; generic test
   * directories (`test/`, `__tests__/`) are matched separately from config.
   */
  testFilePattern?: RegExp;
  /**
   * Optional. Present only for a language whose pattern text must be wrapped
   * in a compilation unit before it parses the way real code does (see
   * {@link PatternWrapper}). Absent => `compilePattern` behaves exactly as it
   * did before this hook existed.
   */
  patternWrapper?: PatternWrapper;
  /** Optional. Declaration-level pattern wrappers (see {@link DeclarationWrapper}). */
  declarationWrappers?: readonly DeclarationWrapper[];
  /**
   * Optional. Node types that wrap ONE call argument in this grammar, e.g.
   * kotlin's `value_argument` and csharp's `argument`. Absent for the
   * "flat" grammars whose argument list holds the argument expressions
   * directly (js/ts, python, java, go, php) — and absence is load-bearing:
   * the matcher code path this feeds is then unreachable, so those grammars'
   * matching behaviour is byte-identical to before this field existed.
   *
   * CONSUMED BY EXACTLY ONE THING: the matcher's ellipsis handling
   * (matcher.ts). `...` in pattern text means "zero or more remaining
   * arguments", which the matcher detects by finding the ellipsis sentinel as
   * a LEAF child of the pattern's argument list. In a wrapping grammar the
   * sentinel instead parses INSIDE its own wrapper
   * (`value_argument[simple_identifier "__SCANX_ELLIPSIS__"]`), so without
   * this declaration `...` degraded to "exactly one argument" there and packs
   * had to ship one clause per call arity. With it, the matcher unwraps:
   *
   *   - a pattern child whose type is listed here AND whose sole named
   *     content is the ellipsis sentinel IS the ellipsis;
   *   - a wrapper containing anything else is an ORDINARY argument and is
   *     matched structurally, exactly as before.
   *
   * PATTERN SIDE ONLY. Real-source arguments stay wrapped; the zero-or-more
   * logic consumes them positionally without inspecting them, so nothing here
   * changes how a non-ellipsis argument is compared.
   */
  argWrapperTypes?: readonly string[];
  /**
   * Optional. The grammar's COMMENT node types. Tree-sitter parses comments as
   * named "extra" children that can land inside any list (arguments, object
   * properties, decorators); the matcher skips source children of these types,
   * so an argument list with an inline comment, or a commented decorator line, still matches its
   * pattern. Source side only — a pattern never contains comments.
   */
  commentTypes?: readonly string[];
  /**
   * Optional. SOURCE node type -> the PATTERN node type it is matched as, for
   * a construct a pattern cannot be written as but whose children have the
   * same shape as one it can (java: a `field_declaration` is only legal in a
   * class body, a pattern is compiled standalone as a
   * `local_variable_declaration`). The matcher and the candidate prefilter
   * both consult it; absent = exact type equality, as before.
   */
  nodeTypeAliases?: Readonly<Record<string, string>>;
  /**
   * Optional. Node types whose operator is an ANONYMOUS token rather than an
   * `operator` field (python `comparison_operator` names its field
   * `operators`; kotlin's equality/comparison expressions have no field at
   * all). For a pattern node of one of these types the matcher requires the
   * source node's anonymous tokens to equal the pattern's, so `$A == $B`
   * does not match `$A is None` or `$A != $B`.
   */
  operatorNodeTypes?: readonly string[];
  /**
   * Optional (ruby Task 8a). Children a PATTERN may leave out: for a pattern
   * node of one of `types` that has NO child at `field`, the matcher drops the
   * source node's child at `field` (if any) before comparing children, so the
   * pattern matches with or without it. A pattern node that HAS that child
   * still requires a matching one. For a construct every call form may carry
   * but a rule rarely cares about (ruby: a call's trailing block,
   * `Open3.popen3(cmd) { |i, o, e, t| ... }` against `Open3.$O3($DATA, ...)`).
   * Context operators (`pattern-inside` / `pattern-not-inside`) match by the
   * same rule: a block-less `File.open($P)` encloses code in that call's block.
   * Absent = every named child must match, as before.
   *
   * `ifEllipsis: true` turns an entry around: the source child is never dropped;
   * instead a PATTERN child at `field` that holds only an ellipsis also matches a
   * source node with no child there at all (ruby: `Thread.new(...)` /
   * `$M.transaction(...)` match the block-only `Thread.new { }`, which has no
   * `arguments` child). Any other pattern child there still needs a source child.
   */
  omittableChildren?: readonly { types: readonly string[]; field: ChildSelector; ifEllipsis?: boolean }[];
  /** Optional. Views this file renders (controller actions, page models); see {@link ViewRenderSite}. */
  viewRenders?: (root: TsNode, file: string) => ViewRenderSite[];
  /** Optional. Web framework route shapes (Plan 9 route model, routes.ts). */
  routeSpecs?: readonly RouteSpec[];
  /**
   * Optional. The decorations on a function unit and on its enclosing class
   * (method-level first). Required for a `decorated` route spec; a pure
   * reader of the grammar's decorator / annotation / attribute nodes.
   */
  handlerDecorations?: (unit: TsNode) => Decoration[];
  /**
   * Optional, default false/absent. Set when THIS LANGUAGE's own source
   * syntax uses a `$UPPERCASE` shape that collides with scanx's `$NAME`
   * metavariable sentinel — so a rule pattern's `$UPPERCASE` token is
   * ambiguous between "this is a metavariable capture" and "this is a
   * literal token in the language itself" (php: `$DATA` is an ordinary PHP
   * variable; kotlin: `"...$ID"` is a string-template interpolation). The
   * loader's metavar-collision lint (loader.ts) consults this flag — via
   * `getLanguageSupport`, never a hardcoded language id — to decide whether
   * a language-ONLY rule containing such a token deserves the informational
   * warning. A language whose own syntax has no such collision (the
   * overwhelming majority) simply omits this field.
   */
  metavarSigilCollides?: boolean;
  /**
   * A metavariable in a position only a sigiled variable may occupy (a PHP
   * assignment target) does not parse as a bare sentinel. When set and a
   * pattern fails to parse, compilation retries with the sigil kept on one
   * metavariable at a time (`$Q` -> `$__SCANX_MV_Q__`), which then binds the
   * variable's name.
   */
  metavarSigilRetry?: boolean;
  /** Config languages: the documents of a parsed file (one per YAML document). */
  documents?: (root: TsNode) => DocNode[];
  /** Config languages: generated files of this language that are not configuration (never analyzed). */
  generatedFiles?: RegExp;
  /** Grammarless config languages (TEXT_LANGUAGES): the documents of a file's source text. */
  textDocuments?: (source: string, warn?: (msg: string) => void) => DocNode[];
  /**
   * View languages (VIEW_LANGUAGES): markup with embedded `host`-language code.
   * `toVirtual` turns a view into host code with the same line layout plus its
   * output spans; the engine runs the host's rules (those not marked
   * `views: false`) on that code and `view:` rules on the spans.
   */
  view?: {
    host: LanguageId;
    toVirtual(source: string): VirtualView;
    /** Languages whose code a view may embed (`VirtualView.embedded`): their rules may apply to a view. */
    embeds?: readonly LanguageId[];
    /**
     * Adjusts this view's spans from the project's other views (layouts, partials,
     * folder-wide imports), keyed by repo-relative path. Mutates `vv` in place.
     */
    link?(file: string, vv: VirtualView, views: ReadonlyMap<string, VirtualView>): void;
    /** The project view files (keys of `views`) a host file's render resolves to. */
    renderTargets?(render: ViewRender, fromFile: string, views: ReadonlyMap<string, unknown>): string[];
    /** The project views this view renders as partials (their model may come from this view's). */
    partialTargets?(file: string, vv: VirtualView, views: ReadonlyMap<string, unknown>): string[];
  };
}
