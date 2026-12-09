import type { LanguageSupport, Decoration } from "./types.js";
import type { TsNode as KtNode } from "../ast.js";
import { spanWrapper } from "./span-wrapper.js";

/** Trailing identifier segment of a (dotted) name. */
const ktLastName = (text: string): string => /([A-Za-z_$][\w$]*)\s*$/.exec(text)?.[1] ?? text;

/**
 * Annotations in a declaration's `modifiers`. Verified: `@PostMapping("/x")` ->
 * annotation(constructor_invocation(user_type, value_arguments(value_argument(...))));
 * `@RestController` -> annotation(user_type). No field names in this grammar.
 */
function ktAnnotations(decl: KtNode, fromClass: boolean): Decoration[] {
  const mods = decl.namedChildren.find((c) => c.type === "modifiers");
  const out: Decoration[] = [];
  for (const a of mods?.namedChildren ?? []) {
    if (a.type !== "annotation") continue;
    const inv = a.namedChildren.find((c) => c.type === "constructor_invocation");
    const type = (inv ?? a).namedChildren.find((c) => c.type === "user_type");
    const argsNode = inv?.namedChildren.find((c) => c.type === "value_arguments");
    out.push({
      name: ktLastName(type?.text ?? ""), fromClass,
      args: (argsNode?.namedChildren ?? []).map((v) => {
        const kids = v.namedChildren;
        return kids.length === 2 && kids[0]!.type === "simple_identifier"
          ? { key: kids[0]!.text, node: kids[1]! } : { key: null, node: kids[0] ?? v };
      }),
    });
  }
  return out;
}

/**
 * The BARE call a lambda is the trailing argument of, or null. Verified shapes:
 * `post("/x") { }` -> call_expression[call_expression[simple_identifier "post",
 * call_suffix[value_arguments]], call_suffix[annotated_lambda[lambda_literal]]];
 * `get { }` -> call_expression[simple_identifier "get", call_suffix[annotated_lambda]].
 * A call ON a receiver (`client.post(url) { }`, a navigation_expression callee)
 * is never bare, so HTTP-client calls are not read here.
 */
function ktTrailingCall(lambda: KtNode): { name: string; args: KtNode[] } | null {
  const ann = lambda.parent;
  const suffix = ann?.type === "annotated_lambda" ? ann.parent : null;
  const call = suffix?.type === "call_suffix" ? suffix.parent : null;
  if (call?.type !== "call_expression") return null;
  const callee = call.namedChildren[0];
  if (callee?.type === "simple_identifier") return { name: callee.text, args: [] };
  if (callee?.type !== "call_expression") return null;
  const name = callee.namedChildren[0];
  const inner = callee.namedChildren.find((c) => c.type === "call_suffix");
  const valueArgs = inner?.namedChildren.find((c) => c.type === "value_arguments");
  if (name?.type !== "simple_identifier" || !valueArgs || inner!.namedChildCount !== 1) return null;
  return { name: name.text, args: valueArgs.namedChildren.map((v) => v.namedChildren[0] ?? v) };
}

/**
 * The method name of a call ON a receiver whose trailing lambda this is
 * (`application.routing { }` -> "routing"), or null.
 */
function ktReceiverTrailingName(lambda: KtNode): string | null {
  const ann = lambda.parent;
  const suffix = ann?.type === "annotated_lambda" ? ann.parent : null;
  const call = suffix?.type === "call_suffix" ? suffix.parent : null;
  const callee = call?.type === "call_expression" ? call.namedChildren[0] : null;
  if (callee?.type !== "navigation_expression") return null;
  const nav = callee.namedChildren[callee.namedChildCount - 1];
  const id = nav?.type === "navigation_suffix" ? nav.namedChildren[nav.namedChildCount - 1] : null;
  return id?.type === "simple_identifier" ? id.text : null;
}

/** Ktor routing DSL (depth phase 5): verb blocks, and the blocks that make a routing context. */
const KTOR_VERBS = new Set(["get", "post", "put", "delete", "patch"]);
const KTOR_CONTEXTS = new Set(["routing", "route"]);
/** Extension receivers whose functions register routes (`fun Route.api() { post("/x") { } }`). */
const KTOR_RECEIVERS = /^(Route|Routing)$/;

/**
 * A Ktor route handler is the trailing lambda of a bare verb call
 * (`post("/x") { }`, `get { }`) that sits in a routing context: inside a
 * `routing { }` / `route("/p") { }` block or an extension function on Route.
 * It reads as decorations: the verb (with its path) as the route decoration,
 * the joined `route(...)` prefixes as one class-level `route` prefix, and
 * every other enclosing bare block (`authenticate { }`, `rateLimit(...) { }`,
 * `withRole(...) { }`) as a guard named by its call. A verb block outside a
 * routing context (an HttpClient extension's `post(url) { }`) is not a route.
 */
function ktorDecorations(lambda: KtNode): Decoration[] {
  const verb = ktTrailingCall(lambda);
  if (!verb || !KTOR_VERBS.has(verb.name)) return [];
  const own = verb.args[0];
  if (own && own.type !== "string_literal") return [];
  const prefixes: string[] = [];
  const guards: Decoration[] = [];
  let routing = false;
  for (let cur = lambda.parent; cur; cur = cur.parent) {
    if (cur.type === "function_declaration") {
      // The RECEIVER type precedes the function's name; a user_type after it is the
      // return type (`fun build(): Route`), which makes no routing context.
      const kids = cur.namedChildren;
      const nameAt = kids.findIndex((c) => c.type === "simple_identifier");
      const recv = kids.slice(0, nameAt < 0 ? 0 : nameAt).find((c) => c.type === "user_type");
      if (recv && KTOR_RECEIVERS.test(recv.text)) routing = true;
      break;
    }
    if (cur.type !== "lambda_literal") continue;
    // `application.routing { }`: a routing block called on a receiver (only `routing`;
    // a receiver verb is an HTTP client call).
    if (ktReceiverTrailingName(cur) === "routing") { routing = true; continue; }
    const outer = ktTrailingCall(cur);
    if (!outer || KTOR_VERBS.has(outer.name)) continue;
    if (KTOR_CONTEXTS.has(outer.name)) {
      routing = true;
      const p = outer.args[0];
      if (outer.name === "route" && p?.type === "string_literal") prefixes.unshift(p.text.slice(1, -1));
      continue;
    }
    guards.push({ name: outer.name, args: [], fromClass: true });
  }
  if (!routing) return [];
  const out: Decoration[] = [{ name: verb.name, args: own ? [{ key: null, node: own }] : [], fromClass: false }, ...guards];
  if (prefixes.length > 0) {
    // One synthetic string node holding the joined prefix: the route model reads
    // only a prefix argument's text (routes.ts stringValue).
    const joined = prefixes.map((p, i) => (i === 0 ? p.replace(/\/+$/, "") : p.replace(/^\/+|\/+$/g, ""))).join("/");
    out.push({ name: "route", args: [{ key: null, node: { text: JSON.stringify(joined) } as unknown as KtNode }], fromClass: true });
  }
  return out;
}

function kotlinDecorations(unit: KtNode): Decoration[] {
  if (unit.type === "lambda_literal") return ktorDecorations(unit);
  if (unit.type !== "function_declaration") return [];
  const out = ktAnnotations(unit, false);
  for (let cur = unit.parent; cur; cur = cur.parent) {
    if (cur.type === "class_declaration") { out.push(...ktAnnotations(cur, true)); break; }
  }
  return out;
}

/**
 * Every node type and shape below is verified against real parse output from
 * this repo's pinned tree-sitter-kotlin grammar (probed via a scratch vitest
 * file, deleted before commit; the dumps are reproduced in task-11-report.md).
 * The brief's best-effort table needed several corrections, each noted inline.
 *
 * THE ONE GRAMMAR FACT THAT SHAPES THIS WHOLE FILE: tree-sitter-kotlin
 * defines NO FIELD NAMES AT ALL. Enumerating `Language.fieldNameForId` over
 * the grammar returns an EMPTY set, and a TreeCursor reports a null field name
 * for every child of every node probed. `childForFieldName` therefore returns
 * null for every node type and every name, always. Consequences:
 *   - assignmentSpecs are expressed with ChildSelector's positional /
 *     by-child-type forms (see types.ts) — this is the grammar that motivated
 *     it, alongside C#'s fieldless variable_declarator;
 *   - callSpecs and paramsField are expressed with SelectorPath (Plan 5 Task
 *     2). Plan 4 had to DROP both, because a CallSpec's argument list sits two
 *     levels below the call node (`call_expression > call_suffix >
 *     value_arguments`) and a single ChildSelector addresses one level. A
 *     SelectorPath — a selector, or an array of them applied stepwise — reaches
 *     it, so kotlin is no longer intraprocedural-only: call-argument seeds,
 *     parameter summaries and cross-function linking all work. The residual
 *     gaps (trailing lambdas, default-value parameter indices) are recorded on
 *     the fields themselves below.
 *
 * METAVARIABLE COLLISION NOTE (spec §5, php's lint): a kotlin STRING TEMPLATE
 * interpolates with `$id` / `${expr}`, so kotlin shares php's hazard — pattern
 * text containing `$UPPERCASE` is metavariable-substituted before parsing, in
 * EVERY language, so a kotlin pattern that needs to match a LITERAL `$VAR`
 * template reference (e.g. `"WHERE id = $ID"`) cannot express it: the `$ID`
 * becomes a metavariable sentinel. The metavar-collision lint (loader.ts) now
 * covers this: it keys off {@link LanguageSupport.metavarSigilCollides} (set
 * true below), not a hardcoded language id, so a kotlin-only rule whose
 * pattern text contains a `$UPPERCASE` token gets the same one-per-rule
 * informational warning php rules do. None of the shipped kt.* rules needs a
 * literal template reference — they match the CALL, and taint reaches through
 * the template by leaf text (see the literalNodeTypes note below) — so this
 * pack's own `$DATA`/`$X`/`$DB`/`$WV` metavariable-bearing sink patterns DO
 * trip the lint at discovery time, but those warnings are suppressed by
 * origin (rules-discovery.ts's `loadDiscoveredRules`: a warning-level lint
 * note from a rule under the built-in `@scanx-sec/rules` package is never
 * surfaced), so scan output stays clean. Lowercase `$id` is untouched by
 * substitution and is fine.
 */
export const kotlinSupport: LanguageSupport = {
  // Verified: packages/parser's detectLanguage maps ".kt"/".kts" to the
  // LanguageId "kotlin" (packages/parser/src/languages.ts); "kt" is an
  // EXTENSION in that map's key space, not itself a LanguageId, so the brief's
  // `["kotlin", "kt"]` does not typecheck — same correction csharp.ts made.
  ids: ["kotlin"],
  // Verified all three exist: `fun m() {...}` -> function_declaration;
  // `val f = { a: Int -> a }` and a trailing-lambda argument -> lambda_literal;
  // `fun(a: Int): Int { ... }` -> anonymous_function.
  functionNodeTypes: ["function_declaration", "lambda_literal", "anonymous_function"],
  // Verified: every name-shaped leaf is `simple_identifier` — including a soft
  // keyword used as a name (`intent.data`'s `data` is a simple_identifier with
  // an anonymous `data` token child, so it is still a LEAF by namedChildCount).
  // type_identifier (the node type of `String` in `val x: String`) is
  // DELIBERATELY EXCLUDED: unitNames takes the LAST identifier leaf under an
  // assignment's lhs, and a type annotation lives inside that same
  // variable_declaration — including type_identifier would name the unit after
  // its type instead of its variable.
  //
  // interpolated_identifier is the `result` of `"x $result"`: a LEAF directly
  // under string_literal (a literalNodeTypes entry). The taint walk treats a
  // leaf inside a literal as literal CONTENT unless its type is listed here, so
  // without it a `$name` template would stop propagating. It only ever occurs
  // inside a string, so no callee/unit-name consumer can meet it.
  identifierNodeTypes: ["simple_identifier", "interpolated_identifier"],
  assignmentSpecs: [
    // `val x = f()` -> property_declaration[binding_pattern_kind,
    // variable_declaration, "=", <expr>]. No fields (see the header), so:
    //   - lhs by CHILD TYPE. Also what separates this spec from the
    //     destructuring one below: exactly one of the two lhs types is ever
    //     present, so the other spec's lookup returns null and the taint walk
    //     skips it. (An index would not separate them.)
    //   - rhs by NEGATIVE index — the initializer is the LAST named child.
    //     Verified against every shape this production takes:
    //       `val x = f()`            [bpk, vd, expr]             -> expr
    //       `private val x = f()`    [modifiers, bpk, vd, expr]  -> expr
    //       `@Inject val y = g()`    [modifiers, bpk, vd, expr]  -> expr
    //     A positive index cannot address both, because `modifiers` is an
    //     OPTIONAL LEADING child (and a private/annotated property is entirely
    //     ordinary Android code).
    //     WHERE THERE IS NO INITIALIZER AT ALL (`var y: String`, [bpk, vd])
    //     the last named child IS the lhs. This is NOT the harmless no-op the
    //     first version of this comment claimed (review finding, two FPs
    //     reproduced): bindNames and taintOf read that one subtree through
    //     different lenses, so a TYPE ANNOTATION inside it is simultaneously
    //     a bound name and a taint-carrying leaf — `var cmd: String` would
    //     fabricate taint on `cmd` whenever a name spelled `String` were
    //     tainted, and a redeclaration would re-propagate a stale taint. The
    //     generic self-assignment guard in taint.ts's propagateUnit (rhs and
    //     lhs resolving to the SAME node carries no information in any
    //     grammar) skips the node instead, which restores the intended
    //     "declaration with no initializer changes nothing" behaviour.
    //     ACCEPTED RESIDUAL: a property that has BOTH an initializer and an
    //     accessor (`var x = 1  get() = field`) puts the accessor last, so the
    //     initializer hop is missed (a false negative, never a false
    //     positive); a property with ONLY an accessor (`val x get() = f()`)
    //     takes the accessor as its rhs, which is in fact where its value
    //     comes from.
    { types: ["property_declaration"], lhs: { childType: "variable_declaration" }, rhs: { namedIndex: -1 }, declares: true },
    // `val (a, b) = pair` -> property_declaration[bpk, multi_variable_declaration,
    // "=", <expr>] (verified). Same rhs; the lhs type is what makes
    // destructurePatternTypes bind both names.
    { types: ["property_declaration"], lhs: { childType: "multi_variable_declaration" }, rhs: { namedIndex: -1 }, declares: true },
    // `y = h()` -> assignment[directly_assignable_expression, "=", <expr>], and
    // `y += h()` the same with a `+=` token (both verified). Exactly two named
    // children in both shapes, so plain positions are exact.
    // ACCEPTED, and shared with every other executor: an augmented assignment is
    // treated as a plain one, so `y += clean` CLEARS y's taint (false negative);
    // and a qualified target (`obj.field = x`) binds the name "obj.field", which
    // no leaf ever equals, so that hop is not followed either.
    //
    // ACCEPTED v1 RESIDUAL, AND THIS ONE IS FP-SIDE (review ruling; pinned by a
    // test in languages.test.ts): `x = null` does NOT clear x's taint. `null` is
    // an ANONYMOUS token in this grammar (see literalNodeTypes below), so such an
    // assignment has only ONE named child; rhs `{ namedIndex: 1 }` resolves to
    // nothing and the taint walk skips the node, leaving the earlier taint
    // standing. So `var cmd = intent.getStringExtra("c"); cmd = null; exec(cmd)`
    // still reports. The obvious alternative — treating a MISSING rhs as a clean
    // value and clearing — is worse and was rejected: it would flip csharp's
    // pinned bare-declaration behaviour (`string id2;` must NOT clear an
    // unrelated name's taint), which is the same "no rhs resolved" shape.
    // Separating the two needs the executor to distinguish "no right-hand side
    // exists" from "the right-hand side is an anonymous token"; deferred to
    // Plan 5.
    { types: ["assignment"], lhs: { namedIndex: 0 }, rhs: { namedIndex: 1 } },
  ],
  // multi_variable_declaration is the genuine destructuring shape (`val (a, b) =
  // pair`). variable_declaration is listed for a DIFFERENT reason, and it
  // matters: taint.ts's bindNames uses a node's RAW TEXT as the bound name
  // unless the node is listed here, and a typed declaration's
  // variable_declaration has the annotation INSIDE it — `val x: String = f()`
  // has the text "x: String", which no identifier leaf can ever equal, so the
  // hop would be silently lost. Listing it routes the lhs through
  // bindingLeafNames instead, which collects simple_identifier leaves only and
  // skips the type_identifier — yielding exactly ["x"]. (For an untyped
  // declaration both paths give the same single name, so nothing changes.)
  destructurePatternTypes: ["variable_declaration", "multi_variable_declaration"],
  bindingIdentifierTypes: ["simple_identifier"],
  // No read-position sub-specs needed, for java's reason: a type annotation's
  // leaf is a DIFFERENT node type (type_identifier / user_type) from a name's
  // (simple_identifier), so it is excluded by bindingIdentifierTypes alone and
  // needs no explicit read-context exclusion.
  patternReadSpecs: [],
  // Verified one literal form each: "s" -> string_literal (with a
  // string_content child), 1 -> integer_literal, 1.5 -> real_literal,
  // true -> boolean_literal (true/false share one node type), 'c' ->
  // character_literal, 1L -> long_literal.
  //
  // The brief's "null_literal" is DROPPED: verified that `val e = null` parses
  // with `null` as an ANONYMOUS token, so there is no named node of any type
  // for it, and no entry here could ever be consulted for it.
  //
  // STRING TEMPLATES, the mirror of C#'s interpolation question — and the
  // grammar forces the OPPOSITE answer. C# gives an interpolated string its own
  // node type (interpolated_string_expression), so csharp.ts could list the
  // plain literal and omit the interpolated one. Kotlin uses ONE node type for
  // both: `"x $id y"` is a `string_literal` whose named children are
  // string_content plus an `interpolated_identifier` (or, for `${a.b}`, an
  // `interpolated_expression` wrapping a real expression) — verified. There is
  // therefore no way to list plain literals without also listing templates.
  // What that costs, exactly:
  //   - taint PROPAGATION is unaffected: firstTaintedLeafUnder walks LEAVES by
  //     TEXT and skips only a leaf inside a literal that is NOT an
  //     identifierNodeTypes entry (string_content). `interpolated_identifier`
  //     is listed there, so `"SELECT $id"` propagates `id`'s taint while a
  //     plain `"id"` does not. Pinned end to end by
  //     the sql-injection fixture and by a live test in languages.test.ts.
  //   - the only consumer that DOES read this list is the `is-not-literal`
  //     constraint (constraints.ts), which would judge a tainted template to be
  //     a literal. That is a FALSE NEGATIVE for such a constraint, never a
  //     false positive, and no shipped kt.* rule uses one. Recorded rather than
  //     silently accepted; splitting it needs a constraint that can ask "does
  //     this literal have named children", which is an engine change.
  literalNodeTypes: [
    "string_literal", "integer_literal", "real_literal", "boolean_literal",
    "character_literal", "long_literal",
  ],
  // Was INERT (the field name "parameters", which this grammar does not
  // define, so paramBindings always returned [] and kotlin parameters were
  // never seeded as interprocedural roots). The parameter list is a direct
  // named child, `function_value_parameters` — verified on every shape:
  //   `fun m(a: String, b: Int)` -> [simple_identifier, function_value_parameters,
  //                                  function_body]
  //   `fun findUser(u: String): String` -> ... function_value_parameters,
  //                                  user_type (the RETURN type), function_body
  //   `fun none()`             -> function_value_parameters is a LEAF "()"
  // By CHILD TYPE rather than an index, because the return-type and modifier
  // children make positions unstable, and because a unit that genuinely has no
  // such child must yield null rather than silently pick a sibling.
  //
  // WHAT EACH PARAMETER BINDS: a `parameter` node is
  // [simple_identifier, user_type[type_identifier]], and bindingIdentifierTypes
  // lists only simple_identifier, so exactly the name binds and the annotation
  // does not (the same reason patternReadSpecs is empty — see above).
  //
  // ACCEPTED BEST-EFFORT INDEXING, the parameter-side twin of the argument
  // index caveat summary.ts documents: a DEFAULT VALUE is a SIBLING of its
  // parameter inside function_value_parameters, not a child of it
  // (`fun f(a: String, b: String = "x", c: Int)` -> [parameter, parameter,
  // string_literal, parameter]), and `vararg` contributes a
  // `parameter_modifiers` sibling too. Both consume a positional index, so
  // every parameter after one shifts. Pinned by test in languages.test.ts.
  //
  // ACCEPTED FN: a `lambda_literal` (also a functionNodeType) names its
  // parameters `lambda_parameters`, which this single path does not reach, so
  // a lambda summarizes with no parameter flows — the same shape ast.ts already
  // documents for an unparenthesized TS arrow. A lambda is rarely a callee the
  // linker's name index can resolve anyway.
  paramsField: { childType: "function_value_parameters" },
  // FP tuning R3 parity with java. Verified: `a == b` -> equality_expression, `a < b` ->
  // comparison_expression, `&&` / `||` -> conjunction_expression / disjunction_expression,
  // `a is T` -> check_expression: each yields a boolean, whatever its operands. An `if`
  // expression's condition has no field in this grammar, so it is not declared (it keeps
  // propagating). Boolean / size CALLS are not declared: a call's callee here is the whole
  // navigation_expression, receiver included, so `{ except: callee }` would keep a tainted
  // receiver's taint anyway (deferred). ARITY is deliberately NOT declared: a trailing lambda
  // (`run(x) { ... }`) sits outside `value_arguments` and a default value is a sibling of
  // the parameters, so neither count is exact (deferred).
  nonValuePositions: {
    operators: [{ types: ["equality_expression", "comparison_expression", "conjunction_expression", "disjunction_expression", "check_expression"] }],
  },
  // Plan 12: as java (Spring). A kotlin parameter's annotations sit in the
  // parameter_modifiers sibling just before it; its type is its second named child.
  handlerParamSources: {
    paramTypes: ["parameter"], typeSelector: { namedIndex: 1 },
    annotationTypes: ["annotation"], annotationName: { namedIndex: 0 },
    precedingAnnotationTypes: ["parameter_modifiers"],
    // Typed scalars (ids, flags, dates) cannot carry an injection payload (final review I1).
    excludeTypes: /^(HttpServletRequest|HttpServletResponse|ServletRequest|ServletResponse|HttpSession|Model|ModelMap|ModelAndView|BindingResult|Errors|Principal|Authentication|Locale|RedirectAttributes|WebRequest|NativeWebRequest|SessionStatus|Pageable|Sort|UriComponentsBuilder|HttpHeaders|int|long|short|byte|boolean|double|float|char|Integer|Long|Short|Byte|Boolean|Double|Float|Character|Int|UUID|LocalDate|LocalDateTime|LocalTime|Instant|OffsetDateTime|ZonedDateTime|Duration|BigDecimal|BigInteger)$|(Service|Repository|Manager|Factory|Provider)$/,
    excludeAnnotations: ["AuthenticationPrincipal", "CurrentUser", "CurrentUsername", "CurrentSecurityContext", "SessionAttribute", "RequestAttribute", "Value", "Autowired"],
  },
  // Was DROPPED (`[]`) in Plan 4 Task 11 because a single ChildSelector cannot
  // reach this grammar's argument list; a SelectorPath can, and with it kotlin
  // gains the interprocedural half of the analysis it was missing.
  //
  // THE SHAPE, verified: `db.rawQuery(q, null)` parses as
  //   call_expression[
  //     navigation_expression[simple_identifier "db",
  //                           navigation_suffix[simple_identifier "rawQuery"]],
  //     call_suffix[value_arguments[value_argument, value_argument]]]
  // and a plain `findUser(u)` the same with a bare simple_identifier callee.
  // So the callee is ALWAYS named child 0 (positional, since no field exists),
  // and the argument list is TWO levels down — the nesting this task's
  // SelectorPath exists for. An empty list (`noArgs()`) is a value_arguments
  // LEAF `()`, which resolves fine and simply has no named children.
  //
  // CALLEE NAMING: taint.ts's calleeName walks the callee subtree and takes the
  // LAST identifierNodeTypes leaf, so `db.rawQuery` keys on "rawQuery" (the
  // method), not "db" (the receiver) — which is what the linker's unique-name
  // index is built from. Verified by test.
  //
  // TRAILING LAMBDAS ARE A DOCUMENTED FALSE NEGATIVE. `list.forEach { }` and
  // `thread { }` put an `annotated_lambda` in the call_suffix INSTEAD of a
  // value_arguments, so the argsField path breaks at its second step and the
  // call contributes no argument seed or to-call edge at all (the walk skips a
  // spec whose side does not resolve). Ordinary calls nested inside the lambda
  // BODY are unaffected — they are their own call_expression nodes. Reaching
  // the lambda argument itself would need the executor contract to express
  // "either of these paths", which no other language needs; recorded rather
  // than guessed at. A mixed call (`obj.method(p) { ... }`) nests an inner
  // call_expression carrying the real value_arguments as the OUTER call's
  // callee, so the outer node resolves no args and is skipped while the inner
  // one seeds normally — the same FN, never a wrong name.
  callSpecs: [
    {
      types: ["call_expression"],
      calleeField: { namedIndex: 0 },
      argsField: [{ childType: "call_suffix" }, { childType: "value_arguments" }],
    },
  ],
  // THE OTHER HALF of making kotlin interprocedural, and it is a direct
  // consequence of the no-fields fact at the top of this file: ast.ts's
  // unitNames reads a unit's own name from the "name" FIELD, which returns
  // nothing here, so every kotlin function would summarize ANONYMOUSLY and the
  // linker's unique-name index could never resolve a callee — a silent,
  // unwarned dead end. A function's name is its first `simple_identifier`
  // child, verified across shapes:
  //   `fun m(...)`          -> [simple_identifier "m", function_value_parameters, body]
  //   `private fun m(...)`  -> [modifiers, simple_identifier "m", ...]
  // By CHILD TYPE, not index, precisely because `modifiers` is an optional
  // LEADING child (the same reason assignmentSpecs' rhs is a negative index).
  // A `lambda_literal` has no simple_identifier child of its own, so it stays
  // anonymous — correct: it has no callable name.
  unitNameSelector: { childType: "simple_identifier" },
  // Verified from the same dump as the callSpecs ruling above: every
  // argument of a kotlin call is wrapped in its own `value_argument` node
  // (`db.rawQuery(q, null)` -> ... value_arguments[value_argument,
  // value_argument]). That is why a rule pattern's `...` used to consume
  // exactly ONE argument here — the ellipsis sentinel parses as
  // `value_argument[simple_identifier "__SCANX_ELLIPSIS__"]`, not as a leaf
  // of the argument list — and why this pack once shipped one sink clause per
  // call arity. Declaring the wrapper type restores the uniform
  // "zero or more remaining arguments" meaning (matcher.ts consumes this and
  // nothing else does; see argWrapperTypes in types.ts).
  //
  // NOTE, and it is the reason the matcher unwraps only the PATTERN side: a
  // real argument is not always a wrapper around a named child. `null` is an
  // anonymous token in this grammar, so `db.rawQuery(q, null)`'s second
  // argument is a value_argument that is itself a LEAF (text "null"). The
  // zero-or-more logic consumes such children whole, without inspecting them.
  // No field names at all in this grammar: compare equality/comparison tokens.
  operatorNodeTypes: ["equality_expression", "comparison_expression"],
  // `a.b`: the object is the first named child (taint.field-reads-clean, Plan 13).
  memberAccessTypes: ["navigation_expression"],
  commentTypes: ["line_comment", "multiline_comment"],
  // `statements`: a block whose only content is `...` is zero-or-more statements, including an
  // empty `{}` (which has no statements node at all) (Plan 9 Task 1).
  // `annotation` > `user_type`: `@...` is zero-or-more annotations, and a `parameter_modifiers`
  // holding only `@...` is zero-or-more parameter entries (Plan 12 Task 8).
  argWrapperTypes: ["value_argument", "statements", "annotation", "user_type", "parameter_modifiers"],
  // A bare annotation pattern, parsed as a modifier of a following dummy class.
  declarationWrappers: [spanWrapper(/^@[\w.:]+\s*(\([^]*\))?$/, "", "\nclass ScanxPattern\n")],
  routeSpecs: [{
    kind: "decorated", framework: "spring",
    routes: { GetMapping: ["GET"], PostMapping: ["POST"], PutMapping: ["PUT"], DeleteMapping: ["DELETE"], PatchMapping: ["PATCH"], RequestMapping: ["ANY"] },
    methodsKeys: ["method"], pathKeys: ["value", "path"], prefixDecorations: ["RequestMapping"],
  }, {
    // Ktor routing DSL (depth phase 5): read off trailing lambdas by ktorDecorations.
    // Lower-case names, so no Spring / Micronaut annotation (`@Get`) is a ktor route.
    kind: "decorated", framework: "ktor",
    routes: { get: ["GET"], post: ["POST"], put: ["PUT"], delete: ["DELETE"], patch: ["PATCH"] },
    prefixDecorations: ["route"],
  }],
  handlerDecorations: kotlinDecorations,
  // Kotlin imports name packages/classes, never a relative source-file path —
  // same posture (and same reason) as java/go/php/csharp.
  importSpecs: [],
  requireCalleeNames: [],
  // Same-package files need no import at all, so file-to-file linking rides
  // the taint linker's unique-name index instead of import resolution.
  // Written out rather than via sameDirectoryResolver() (shared.ts): a
  // future kotlin resolver would key off package/module declarations, not a
  // same-directory extension probe.
  resolveImport: () => null,
  testFilePattern: /(Test|Tests)\.kt$/,
  // NO patternWrapper, and that is a VERIFIED result rather than an omission.
  // Task 5's lesson is that `compilePattern() !== null` proves nothing; the
  // test is whether a standalone-parsed pattern matches the node REAL code
  // produces. Probed by compiling each of this pack's pattern shapes and
  // running findMatches against real in-a-class-in-a-function kotlin source:
  // `Runtime.getRuntime().exec($DATA)`, `$DB.rawQuery($DATA, ...)`,
  // `$DB.execSQL($DATA)`, `$WV.loadUrl($DATA)`,
  // `$WV.evaluateJavascript($DATA, ...)`, `intent.getStringExtra($X)`,
  // `MessageDigest.getInstance("MD5")` (literal-argument equality, java's
  // verified answer — the matcher compares leaf text), `intent.data` (a bare
  // navigation_expression, no call), and the DISCRIMINATING single-argument
  // case `single($DATA)` — all matched, 1 hit each. Kotlin has no
  // statement/expression ambiguity at file scope: a bare call parses as
  // source_file > call_expression, and pattern.ts's generic WRAPPERS set
  // already unwraps source_file. Re-pinned by live tests in languages.test.ts.
  //
  // See the METAVARIABLE COLLISION NOTE at the top of this file: kotlin
  // string templates share php's `$UPPERCASE` collision hazard.
  metavarSigilCollides: true,
};
