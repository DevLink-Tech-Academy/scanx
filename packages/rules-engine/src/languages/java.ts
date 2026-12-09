import type { ClassFact, Decoration, LanguageSupport } from "./types.js";
import type { TsNode } from "../ast.js";

/** Trailing identifier segment of a (dotted / scoped) name. */
const lastName = (text: string): string => /([A-Za-z_$][\w$]*)\s*$/.exec(text)?.[1] ?? text;

/** Annotations in a declaration's `modifiers` (`annotation` / `marker_annotation`). */
function javaAnnotations(decl: TsNode, fromClass: boolean): Decoration[] {
  const mods = decl.namedChildren.find((c) => c.type === "modifiers");
  const out: Decoration[] = [];
  for (const a of mods?.namedChildren ?? []) {
    if (a.type !== "annotation" && a.type !== "marker_annotation") continue;
    const args = a.childForFieldName("arguments")?.namedChildren ?? [];
    out.push({
      name: lastName(a.childForFieldName("name")?.text ?? ""), fromClass,
      args: args.map((x) => x.type === "element_value_pair"
        ? { key: x.childForFieldName("key")?.text ?? null, node: x.childForFieldName("value") ?? x }
        : { key: null, node: x }),
    });
  }
  return out;
}

/** JAX-RS resource-method designators (bare `@GET`, never with arguments). */
const JAXRS_VERBS = new Set(["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]);

/** A method's annotations, then its enclosing class's. */
function javaDecorations(unit: TsNode): Decoration[] {
  if (unit.type !== "method_declaration") return [];
  const out = javaAnnotations(unit, false);
  // HTTP CLIENTS reuse these names: Retrofit's `@GET("users/{id}")` carries its
  // path as an argument, and a MicroProfile Rest Client declares bare `@GET`
  // on bodiless interface methods. Neither is a server route (phase 5).
  const bodiless = unit.childForFieldName("body") === null;
  for (const d of out) {
    if (JAXRS_VERBS.has(d.name) && (bodiless || d.args.length > 0)) d.guardOnly = true;
  }
  for (let cur = unit.parent; cur; cur = cur.parent) {
    if (cur.type === "class_declaration") {
      const classDecs = javaAnnotations(cur, true);
      const servlet = servletRoute(unit, cur, classDecs);
      if (servlet) out.unshift(servlet);
      out.push(...classDecs);
      break;
    }
  }
  return out;
}

/** The first string literal in `n` (itself or nested, e.g. `{"/login"}`), or null. */
function firstString(n: TsNode): TsNode | null {
  if (n.type === "string_literal") return n;
  for (const c of n.namedChildren) { const s = firstString(c); if (s) return s; }
  return null;
}

/** Servlet handler methods (the `servlet` route spec's route names). */
const SERVLET_VERBS = new Set(["doGet", "doPost", "doPut", "doDelete"]);

/**
 * Servlet API (phase 5): `doPost` of a class extending HttpServlet that is
 * mapped by `@WebServlet("/login")` (value / urlPatterns, or positional) is a
 * POST route at that path. A pseudo-decoration named after the method carries
 * the mapping's string literal; web.xml-mapped servlets (no literal path) are
 * not routes.
 */
function servletRoute(unit: TsNode, cls: TsNode, classDecs: Decoration[]): Decoration | null {
  const name = unit.childForFieldName("name")?.text ?? "";
  if (!SERVLET_VERBS.has(name) || unit.childForFieldName("body") === null) return null;
  const base = cls.childForFieldName("superclass")?.text.replace(/^extends\s+/, "") ?? "";
  if (lastName(base) !== "HttpServlet") return null;
  const web = classDecs.find((d) => d.name === "WebServlet");
  const arg = web?.args.find((a) => a.key === "urlPatterns" || a.key === "value")
    ?? web?.args.find((a) => a.key === null);
  const path = arg ? firstString(arg.node) : null;
  return path ? { name, args: [{ key: null, node: path }], fromClass: false } : null;
}

/** Containers whose type arguments are the bound element type (a request parameter list, an optional one). */
const ELEMENT_CONTAINERS = /^(List|Set|Collection|Iterable|Optional|ArrayList|LinkedList|HashSet|LinkedHashSet|TreeSet|SortedSet)$/;

/**
 * The type arguments of a `generic_type` naming one of {@link ELEMENT_CONTAINERS}
 * (`List<Short>` -> `Short`, `Set<java.util.UUID>` -> `java.util.UUID`), or null.
 * Verified: generic_type > [type_identifier "List", type_arguments > type_identifier].
 */
function javaElementTypes(typeNode: TsNode): string[] | null {
  if (typeNode.type !== "generic_type") return null;
  const [outer, args] = [typeNode.namedChildren[0], typeNode.namedChildren.find((c) => c.type === "type_arguments")];
  if (!outer || !args || !ELEMENT_CONTAINERS.test(lastName(outer.text))) return null;
  return args.namedChildren.map((a) => a.text);
}

/** Type declarations. Verified: class_declaration[name, superclass > type, interfaces = super_interfaces > type_list],
 * interface_declaration[name, extends_interfaces > type_list], enum_declaration / record_declaration[name, interfaces]. */
const TYPE_DECLS = new Set(["class_declaration", "interface_declaration", "enum_declaration", "record_declaration"]);
const UNIT_DECLS = new Set(["method_declaration", "constructor_declaration", "lambda_expression"]);

/** The simple name a type node names (`List<X>` -> List, `a.b.C` -> C), or null (`var`, arrays, primitives). */
function simpleTypeName(t: TsNode | null | undefined): string | null {
  if (!t) return null;
  if (t.type === "generic_type") return simpleTypeName(t.namedChildren[0]);
  if (t.type === "type_identifier") return t.text === "var" ? null : t.text;
  if (t.type === "scoped_type_identifier") return lastName(t.text);
  return null;
}

/** Every type declared in the file, with its direct supertypes (simple names) and annotations. */
function javaClassTable(root: TsNode): ClassFact[] {
  const out: ClassFact[] = [];
  const visit = (n: TsNode): void => {
    if (TYPE_DECLS.has(n.type)) {
      const name = n.childForFieldName("name")?.text;
      if (name) {
        const bases: string[] = [];
        const sup = simpleTypeName(n.childForFieldName("superclass")?.namedChildren[0]);
        if (sup) bases.push(sup);
        for (const c of n.namedChildren) {
          if (c.type !== "super_interfaces" && c.type !== "extends_interfaces") continue;
          for (const t of c.namedChildren.find((x) => x.type === "type_list")?.namedChildren ?? []) {
            const b = simpleTypeName(t);
            if (b) bases.push(b);
          }
        }
        out.push({ name, bases, decorations: javaAnnotations(n, true).map((d) => d.name), ...(n.type === "enum_declaration" ? { enum: true } : {}) });
      }
    }
    for (const c of n.namedChildren) visit(c);
  };
  visit(root);
  return out;
}

/** The simple name of the type declaration enclosing `n`. */
function javaEnclosingClass(n: TsNode): string | null {
  for (let cur = n.parent; cur; cur = cur.parent) {
    // An anonymous class (object_creation_expression > class_body) has no name: it may
    // implement any type, so its members belong to none for narrowing.
    if (cur.type === "class_body" && cur.parent?.type === "object_creation_expression") return null;
    if (TYPE_DECLS.has(cur.type)) return cur.childForFieldName("name")?.text ?? null;
  }
  return null;
}

/** Modifier keywords of a declaration (`private`, `static`, `final`, ...). */
function javaModifiers(decl: TsNode): string[] {
  const mods = decl.namedChildren.find((c) => c.type === "modifiers");
  if (!mods) return [];
  const out: string[] = [];
  for (let i = 0; i < mods.childCount; i++) {
    const c = mods.child(i);
    if (c && !c.isNamed()) out.push(c.text);
  }
  return out;
}

/** The same-file field `name` declared by a class enclosing `at`. Verified: field_declaration[modifiers, type, declarator = variable_declarator[name, value]]. */
function javaFieldDeclaration(name: string, at: TsNode): { modifiers: string[]; init: TsNode | null } | null {
  for (let cur = at.parent; cur; cur = cur.parent) {
    if (!TYPE_DECLS.has(cur.type)) continue;
    for (const f of cur.childForFieldName("body")?.namedChildren ?? []) {
      if (f.type !== "field_declaration") continue;
      for (const d of f.namedChildren) {
        if (d.type === "variable_declarator" && d.childForFieldName("name")?.text === name)
          return { modifiers: javaModifiers(f), init: d.childForFieldName("value") };
      }
    }
  }
  return null;
}

/** A method a subclass may override: not private / static / final, in a class that is not final, an enum or a record. */
function javaOverridable(unit: TsNode): boolean {
  if (unit.type !== "method_declaration") return false;
  const mods = javaModifiers(unit);
  if (mods.includes("private") || mods.includes("static") || mods.includes("final")) return false;
  for (let cur = unit.parent; cur; cur = cur.parent) {
    if (cur.type === "class_body" && cur.parent?.type === "object_creation_expression") return false;
    if (TYPE_DECLS.has(cur.type)) return cur.type !== "enum_declaration" && cur.type !== "record_declaration" && !javaModifiers(cur).includes("final");
  }
  return false;
}

/** The value of a plain string literal (escapes resolved); null for a text block or anything else. Verified: string_literal > string_fragment | escape_sequence. */
function javaStringValue(lit: TsNode): string | null {
  if (lit.type !== "string_literal" || lit.text.startsWith('"""')) return null;
  let out = "";
  for (const c of lit.namedChildren) {
    if (c.type === "string_fragment") out += c.text;
    else if (c.type === "escape_sequence") {
      const e = c.text.slice(1);
      out += e === "n" ? "\n" : e === "t" ? "\t" : e === "r" ? "\r" : e === "b" ? "\b" : e === "f" ? "\f" : e === "s" ? " " : e.length === 1 ? e : "\u0000";
    } else return null;
  }
  return out;
}

/**
 * The declared type of variable `name` as seen from `at`: a parameter or local of an
 * enclosing method / lambda (formal_parameter, local_variable_declaration > variable_declarator,
 * enhanced_for_statement, catch_formal_parameter, resource), else a field or record component
 * of an enclosing type. Verified shapes: formal_parameter[type, name]; local_variable_declaration /
 * field_declaration[type, declarator = variable_declarator[name]]; enhanced_for_statement[type, name].
 */
function javaDeclaredType(name: string, at: TsNode): string | null {
  for (let cur = at.parent; cur; cur = cur.parent) {
    if (!UNIT_DECLS.has(cur.type) && !TYPE_DECLS.has(cur.type)) continue;
    const t = scopeTypes(cur).get(name);
    if (t !== undefined) return t;
  }
  return null;
}

/** Declared names -> simple type, per method / lambda (parameters and locals) or type (record components and fields). */
const scopeMemo = new WeakMap<object, Map<string, Map<string, string | null>>>();
const LOCAL_DECLS = new Set(["formal_parameter", "local_variable_declaration", "enhanced_for_statement", "catch_formal_parameter", "resource"]);
function scopeTypes(scope: TsNode): Map<string, string | null> {
  let byScope = scopeMemo.get(scope.tree);
  if (!byScope) scopeMemo.set(scope.tree, (byScope = new Map()));
  const key = `${scope.startIndex}:${scope.endIndex}:${scope.type}`;
  const known = byScope.get(key);
  if (known) return known;
  const out = new Map<string, string | null>();
  const typeOf = (decl: TsNode): string | null =>
    simpleTypeName(decl.childForFieldName("type") ?? decl.namedChildren.find((c) => c.type === "catch_type")?.namedChildren[0]);
  // A name declared twice with different types (sibling blocks) is unknown: no position-aware lookup here.
  const set = (name: string, t: string | null): void => {
    if (!out.has(name)) out.set(name, t);
    else if (out.get(name) !== t) out.set(name, null);
  };
  const record = (decl: TsNode): void => {
    const names = [decl.childForFieldName("name"), ...decl.namedChildren.filter((d) => d.type === "variable_declarator").map((d) => d.childForFieldName("name"))];
    const t = typeOf(decl);
    for (const n of names) if (n) set(n.text, t);
  };
  // A lambda's inferred parameters (`item -> ...`, `(a, b) -> ...`) have no declared type.
  // Verified: lambda_expression[parameters = identifier | inferred_parameters | formal_parameters].
  if (scope.type === "lambda_expression") {
    const ps = scope.childForFieldName("parameters");
    if (ps?.type === "identifier") set(ps.text, null);
    else if (ps?.type === "inferred_parameters") for (const c of ps.namedChildren) set(c.text, null);
  }
  if (TYPE_DECLS.has(scope.type)) {
    for (const c of scope.childForFieldName("parameters")?.namedChildren ?? []) record(c);
    for (const c of scope.childForFieldName("body")?.namedChildren ?? []) if (c.type === "field_declaration") record(c);
  } else {
    const visit = (n: TsNode): void => {
      if (LOCAL_DECLS.has(n.type)) record(n);
      for (const c of n.namedChildren) if (!TYPE_DECLS.has(c.type)) visit(c);
    };
    for (const c of scope.namedChildren) visit(c);
  }
  byScope.set(key, out);
  return out;
}

import { sameDirectoryResolver } from "./shared.js";
import { spanWrapper } from "./span-wrapper.js";

/**
 * All node types and field names below are verified against real parse
 * output from this repo's pinned tree-sitter-java grammar (probed via a
 * scratch vitest file, deleted before commit — see task-3-report.md for the
 * full dumps). Every field matched the brief's best-effort guess exactly; no
 * adjustments were needed.
 */
export const javaSupport: LanguageSupport = {
  ids: ["java"],
  functionNodeTypes: ["method_declaration", "constructor_declaration", "lambda_expression"],
  identifierNodeTypes: ["identifier"],
  assignmentSpecs: [
    // Verified: `String x = f();` -> local_variable_declaration >
    // variable_declarator[name=identifier "x" DIRECT field, value=method_invocation
    // "f()" DIRECT field] — no hop through an intermediate node either side.
    { types: ["variable_declarator"], lhs: "name", rhs: "value", declares: true },
    // Verified: `x = 2;` -> expression_statement > assignment_expression[left=identifier, right=decimal_integer_literal].
    { types: ["assignment_expression"], lhs: "left", rhs: "right" },
  ],
  destructurePatternTypes: [], // java has no destructuring assignment target (record patterns are a Java 21 feature, out of scope)
  bindingIdentifierTypes: ["identifier"],
  // No read-position sub-specs needed: a formal_parameter's type child is a
  // DIFFERENT node type (type_identifier/integral_type/...) from its name
  // child (identifier), so the type never collides with bindingIdentifierTypes
  // on its own; java method parameters also have no default-value syntax to
  // exclude (unlike TS/Python).
  patternReadSpecs: [],
  literalNodeTypes: [
    "string_literal", "decimal_integer_literal", "hex_integer_literal",
    "decimal_floating_point_literal", "true", "false", "null_literal", "character_literal",
  ],
  // Verified: method_declaration/constructor_declaration -> formal_parameters
  // under field "parameters"; lambda_expression -> either formal_parameters
  // (`() -> 1`) or inferred_parameters (`(x) -> ...`), BOTH under the same
  // field name "parameters" — the field name is stable even though the node
  // type under it varies by lambda shape.
  paramsField: "parameters",
  // FP tuning R6. Verified: formal_parameters > formal_parameter | spread_parameter (`String... a`).
  arity: { paramTypes: ["formal_parameter", "spread_parameter"], varargsParamTypes: ["spread_parameter"] },
  // FP tuning R3 / R4c. Verified: ternary_expression[condition, consequence, alternative],
  // binary_expression[left, operator, right], instanceof_expression.
  nonValuePositions: {
    // A switch EXPRESSION's scrutinee only selects an arm: `switch (range) { case "1h" -> "1 hour"; ... }`
    // yields what the arms yield, never the scrutinee. Verified: switch_expression[condition].
    fields: [{ types: ["ternary_expression"], field: "condition" }, { types: ["switch_expression"], field: "condition" }],
    operators: [
      { types: ["binary_expression"], operatorField: "operator", operators: ["==", "!=", "<", ">", "<=", ">=", "&&", "||"] },
      { types: ["instanceof_expression"] },
    ],
    // Library names only (review I2): a project's countQuery(f) / isValid(f) may build text.
    // DSL caveat: jOOQ / QueryDSL `field.contains(x)` / `isNotNull()` return a condition
    // OBJECT, not a boolean — with bound values, so treating it as clean loses no SQL text.
    booleanCalls: /^(equals|equalsIgnoreCase|contains|containsKey|containsValue|containsAll|startsWith|endsWith|matches|exists|anyMatch|allMatch|noneMatch|isEmpty|isBlank|isPresent)$/,
    booleanNameHeuristic: /^(is|has|exists)[A-Z]\w*$/,
    receiverField: "object",
    sizeCalls: /^(size|length|count|hashCode|compareTo|compareToIgnoreCase)$/,
    // `Optional.orElseThrow(() -> new NotFound("..." + id))`: the supplier builds the exception (FP tuning R4).
    thrownArgCalls: /^orElseThrow$/,
  },
  // FP tuning R2: `executor.execute(() -> ...)`, `commands.execute(new Command(id))` and
  // `exec(this::run)` pass code / command objects, not text; `new String(bytes)` and
  // `new StringBuilder(s)` are text. Verified: lambda_expression, method_reference,
  // object_creation_expression[type=type_identifier | scoped_type_identifier | generic_type].
  valueShapes: {
    function: ["lambda_expression", "method_reference"],
    object: { types: ["object_creation_expression"], typeSelector: "type", textTypes: /^(String|StringBuilder|StringBuffer|CharSequence)$/ },
  },
  // Plan 12: Spring MVC binds handler parameters from the request (with or
  // without @RequestParam/@PathVariable/@RequestBody) except injected objects.
  handlerParamSources: {
    paramTypes: ["formal_parameter"], typeSelector: "type",
    annotationTypes: ["marker_annotation", "annotation"], annotationName: "name",
    // Typed scalars (ids, flags, dates) cannot carry an injection payload (final review I1).
    // FP tuning R1: `List<Short>` / `Optional<Long>` / `Set<UUID>` bind typed scalars too.
    elementTypes: javaElementTypes,
    plainType: /^[\w$.]+$/,
    // ...but byte / char arrays and lists carry arbitrary request bytes or text (review I1).
    payloadTypeText: /\b(byte|char|Byte|Character)\s*\[|<\s*(java\.lang\.)?(Byte|Character)\s*>/,
    // FP tuning: types that are never a project enum (a parameter of any other plain type may be one).
    textTypes: /^(String|CharSequence|Object|Map|HashMap|LinkedHashMap|MultiValueMap|List|ArrayList|Set|Collection|Iterable|Optional|MultipartFile|Part|JsonNode|ObjectNode|InputStream|Reader|Resource|byte|char|Byte|Character)$|(Request|Dto|DTO|Command|Form|Body|Payload|Params|Criteria|Filter|Query|Input|Data)$/,
    excludeTypes: /^(HttpServletRequest|HttpServletResponse|ServletRequest|ServletResponse|HttpSession|Model|ModelMap|ModelAndView|BindingResult|Errors|Principal|Authentication|Locale|RedirectAttributes|WebRequest|NativeWebRequest|SessionStatus|Pageable|Sort|UriComponentsBuilder|HttpHeaders|int|long|short|byte|boolean|double|float|char|Integer|Long|Short|Byte|Boolean|Double|Float|Character|Int|UUID|LocalDate|LocalDateTime|LocalTime|Instant|OffsetDateTime|ZonedDateTime|Duration|BigDecimal|BigInteger)$|(Service|Repository|Manager|Factory|Provider)$/,
    // JAX-RS (phase 5): `@Context` injects SecurityContext / UriInfo / the raw
    // request, `@Suspended` an AsyncResponse — neither is bound request data.
    excludeAnnotations: ["AuthenticationPrincipal", "CurrentUser", "CurrentUsername", "CurrentSecurityContext", "SessionAttribute", "RequestAttribute", "Value", "Autowired", "Context", "Suspended"],
  },
  // Verified by live probe (task-4-report.md has the dumps), BOTH Spring shapes
  // on the same method:
  //   `@RequestParam String q`      -> formal_parameter > modifiers >
  //       marker_annotation[name=identifier "RequestParam"]
  //   `@RequestParam("n") String n` -> formal_parameter > modifiers >
  //       annotation[name=identifier "RequestParam", arguments=annotation_argument_list]
  // An unannotated parameter (`String other`) has no `modifiers` child at all,
  // and a METHOD-level annotation (`@RequestMapping("/x")`) hangs off the
  // method_declaration's own `modifiers` — a SIBLING of formal_parameters — so
  // it is out of every parameter's subtree and cannot seed one.
  // The `name` field is what makes this exact rather than a guess:
  // `@PathVariable(value = "id")` has an `identifier "value"` inside its
  // argument list, which a "first identifier descendant" search would return.
  paramAnnotationSpec: {
    annotationNodeTypes: ["marker_annotation", "annotation"],
    nameSelector: "name",
  },
  callSpecs: [
    // Verified: `Runtime.getRuntime().exec(y)` -> method_invocation[object=method_invocation,
    // name=identifier "exec" DIRECT field, arguments=argument_list]. A receiverless
    // call (`bare(c)`) simply has no "object" field (childForFieldName returns
    // null) — calleeField "name" is unaffected either way.
    { types: ["method_invocation"], calleeField: "name", argsField: "arguments" },
    // Verified: `new ProcessBuilder("ls","-l")` -> object_creation_expression[type=type_identifier
    // "ProcessBuilder", arguments=argument_list]. NOTE (documented in task-3-report.md):
    // the "type" field's leaf node type is `type_identifier`, not `identifier`, so
    // it is not covered by identifierNodeTypes (`["identifier"]` only). The real
    // consumers of identifierNodeTypes are unitNames/enclosingFunctionName (ast.ts)
    // and calleeName (taint.ts) — NOT bindingLeafNames, which reads
    // bindingIdentifierTypes/patternReadSpecs instead and never cross-reads this
    // field. So leaving type_identifier out of identifierNodeTypes does not risk
    // binding-name pollution; the actual, observable consequence is narrower:
    // taint.ts's calleeName() finds no `identifier`-typed leaf under this "type"
    // field, so it returns null for `new X(...)` calls. This only affects
    // interprocedural call-arg summaries (Task 7 cross-function tracking, keyed
    // off calleeName); same-function sink pattern matching (matcher.ts) is purely
    // structural and unaffected — every `new ...($DATA)` sink in base.yaml below
    // matches correctly in-function. Documented v1 boundary, not a bug.
    { types: ["object_creation_expression"], calleeField: "type", argsField: "arguments" },
  ],
  importSpecs: [], // java imports are package/classpath-based, not file-path; resolveImport handles same-dir opacity
  requireCalleeNames: [],
  resolveImport: sameDirectoryResolver([".java"]),
  testFilePattern: /(Test|Tests|IT)\.java$/,
  // `expression_statement`: a `...;` statement in a pattern block is zero-or-more statements (Plan 9 Task 1).
  // marker_annotation: `@...` in a declaration pattern is a modifiers slot
  // matching zero or more annotations (only pattern text can produce it).
  // modifiers: a modifiers slot holding only `@...` is itself zero-or-more, so `@... $T $P` also
  // matches a parameter with no modifiers node at all (Plan 12 Task 8).
  argWrapperTypes: ["expression_statement", "marker_annotation", "modifiers"],
  // A bare annotation pattern (`@CrossOrigin(origins = "*")`) does not parse
  // at file scope; it does as a modifier of a following dummy class.
  declarationWrappers: [spanWrapper(/^@[\w.]+\s*(\([^]*\))?$/, "", "\nclass ScanxPattern {}\n")],
  // `a.b`: the object is the first named child (taint.field-reads-clean, Plan 13).
  memberAccessTypes: ["field_access"],
  commentTypes: ["line_comment", "block_comment"],
  // A field is only legal inside a class body, so no pattern can compile to a
  // field_declaration; its children (modifiers?, type, variable_declarator)
  // have the local declaration's shape, so `String $N = $V;` covers both
  // (Plan 8 Task 6; see nodeTypeAliases in types.ts).
  nodeTypeAliases: { field_declaration: "local_variable_declaration" },
  routeSpecs: [{
    kind: "decorated", framework: "spring",
    routes: { GetMapping: ["GET"], PostMapping: ["POST"], PutMapping: ["PUT"], DeleteMapping: ["DELETE"], PatchMapping: ["PATCH"], RequestMapping: ["ANY"] },
    methodsKeys: ["method"], pathKeys: ["value", "path"], prefixDecorations: ["RequestMapping"],
  }, {
    // JAX-RS (phase 5): `@POST` designates the verb, `@Path` on the method is its
    // path and on the class its prefix; every other annotation is a guard
    // (`@RolesAllowed`, `@PermitAll`, `@Authenticated`).
    kind: "decorated", framework: "jaxrs",
    routes: { GET: ["GET"], POST: ["POST"], PUT: ["PUT"], DELETE: ["DELETE"], PATCH: ["PATCH"], HEAD: ["HEAD"], OPTIONS: ["OPTIONS"] },
    pathKeys: ["value"], prefixDecorations: ["Path"],
  }, {
    // Servlet API (phase 5): javaDecorations synthesises a `doPost`-style
    // pseudo-decoration for an HttpServlet mapped by a literal @WebServlet path.
    kind: "decorated", framework: "servlet",
    routes: { doGet: ["GET"], doPost: ["POST"], doPut: ["PUT"], doDelete: ["DELETE"] },
  }],
  handlerDecorations: javaDecorations,
  // FP tuning R4a / R4 / R5 / G1: call summaries. Verified: return_statement / throw_statement
  // [value = first named child]; if_statement[condition = condition > expr, consequence,
  // alternative]; unary_expression[operator "!", operand]; binary_expression[left, operator, right];
  // try_statement[body] > catch_clause[body]; method_declaration[body] (absent: abstract / interface).
  callSummaries: {
    returnTypes: ["return_statement"], throwTypes: ["throw_statement"], bodyField: "body",
    ifTypes: ["if_statement"], ifFields: { condition: "condition", consequence: "consequence", alternative: "alternative" },
    wrapperTypes: ["condition", "parenthesized_expression"],
    negation: { types: ["unary_expression"], operatorField: "operator", operator: "!" },
    logical: { types: ["binary_expression"], operatorField: "operator", or: "||", and: "&&" },
    blockTypes: ["block"], statementTypes: ["expression_statement"],
    straightStatements: ["expression_statement", "local_variable_declaration"],
    // Verified: enhanced_for_statement[type, name, value, body].
    loopBindings: [{ types: ["enhanced_for_statement"], name: "name", value: "value" }],
    tryTypes: ["try_statement", "try_with_resources_statement"], catchTypes: ["catch_clause"],
    allowChecks: /^(contains|containsKey)$/,
    patternChecks: /^matches$/,
    // `Kind.valueOf(x)`, `Integer.parseInt(x)`, `UUID.fromString(x)` throw on anything outside their set.
    parseChecks: /^(valueOf|parseInt|parseLong|parseShort|parseByte|parseDouble|parseFloat|fromString)$/,
    // JDK parsers that throw outside their set; any other `T.valueOf(x)` only for a project enum.
    parseReceivers: /^(java\.lang\.|java\.util\.)?(Integer|Long|Short|Byte|Double|Float|UUID|BigDecimal|BigInteger)$/,
    enumReceiver: /^([\w$]+\.)*[A-Z][\w$]*$/,
    constantReceiver: /^([\w$]+\.)*[A-Z][A-Z0-9_]*$/,
    constantFactories: /^([\w$]+\.)*(Set|List|Map|EnumSet|Arrays|Collections|ImmutableSet|ImmutableList|ImmutableMap)\.(of|ofEntries|entry|asList|copyOf|unmodifiable\w+|singleton\w*|empty\w*|noneOf|allOf|range)$/,
    immutableFactories: /^([\w$]+\.)*(Set|List|Map|ImmutableSet|ImmutableList|ImmutableMap|Collections)\.(of|ofEntries|copyOf|unmodifiable\w+|singleton\w*|empty\w*)$/,
    mutatingCalls: /^(put|putAll|putIfAbsent|add|addAll|offer|push|remove|removeAll|removeIf|retainAll|clear|compute\w*|merge|replace\w*|set)$/,
    readOnlyCalls: /^(get\w*|find\w*|query\w*|contains\w*|is[A-Z]\w*|has[A-Z]\w*|equals\w*|compareTo\w*|size|length|isEmpty|isBlank|toString|hashCode|stream|iterator|keySet|values|entrySet|charAt|substring|trim|strip\w*|to(Lower|Upper)Case|indexOf|lastIndexOf|startsWith|endsWith|matches|format|valueOf|of|ofNullable|copyOf|orElse\w*|map|flatMap|filter|collect|toList|toArray|join|split|replace\w*|concat|apply|test|accept)$/,
    fieldDeclaration: javaFieldDeclaration,
    constantModifiers: { static: "static", final: "final", private: "private" },
    stringValue: javaStringValue,
    // Identifier characters only: a quote, a space, `;`, `/` or `:` admits SQL / a URL.
    patternSafeChars: /^[A-Za-z0-9_.\-]$/,
    overridable: javaOverridable,
    // Verified: assignment_expression[left, operator ("=" | "+=" | ...), right]; array_access[array, index].
    assignOperator: { types: ["assignment_expression"], field: "operator", plain: "=" },
    indexAccessTypes: ["array_access"],
    loopTypes: ["for_statement", "enhanced_for_statement", "while_statement", "do_statement"],
    branchTypes: ["switch_expression", "switch_statement", "switch_block_statement_group", "switch_rule", "catch_clause", "finally_clause"],
    egressChecks: /^(isSiteLocalAddress|isLoopbackAddress|isLinkLocalAddress|isAnyLocalAddress|isMulticastAddress)$/,
    constantLookups: /^get$/,
    // JdbcTemplate reads and Spring Data / JPA repository finders.
    lookupCalls: /^(query|queryFor\w+|find\w*|get\w*ById)$/,
  },
  // FP tuning: types and their supertypes, for linker receiver narrowing.
  classTable: javaClassTable,
  // Verified: method_invocation[object = this | super | identifier | field_access | ..., name, arguments].
  receiverTypes: {
    callTypes: ["method_invocation"], receiverField: "object",
    selfTypes: ["this", "super"], nameTypes: ["identifier"], typeName: /^[A-Z][\w$]*$/,
    libraryTypes: /^(String|StringBuilder|StringBuffer|CharSequence|Object|Objects|Optional|List|ArrayList|LinkedList|Map|HashMap|LinkedHashMap|TreeMap|Set|HashSet|LinkedHashSet|TreeSet|Collection|Collections|Arrays|Iterator|Stream|IntStream|Collectors|Logger|Log|Math|Integer|Long|Short|Double|Float|Boolean|Character|UUID|LocalDate|LocalDateTime|LocalTime|Instant|OffsetDateTime|ZonedDateTime|Duration|BigDecimal|BigInteger|Pattern|Matcher|System|Thread|URI|URL|URLEncoder|URLDecoder|Base64|Files|Paths|Path|File|JdbcTemplate|NamedParameterJdbcTemplate|EntityManager|ResponseEntity|HttpHeaders|MediaType|ObjectMapper|JsonNode|ObjectNode|ArrayNode|RestTemplate|RestClient|WebClient|HttpClient|HttpServletRequest|HttpServletResponse|HttpSession|Model|ModelMap|MessageDigest|Cipher|SecureRandom|Random|Statement|PreparedStatement|Connection|ResultSet|Query|TypedQuery|NativeQuery|Session|SqlSession|DSLContext)$/,
    enclosingClass: javaEnclosingClass, declaredType: javaDeclaredType,
  },
};
