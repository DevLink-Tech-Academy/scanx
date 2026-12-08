import type { LanguageSupport, PatternWrapper } from "./types.js";
import type { TsNode } from "../ast.js";
import { spanWrapper } from "./span-wrapper.js";

/**
 * Every node type and field name below is verified against real parse output
 * from this repo's pinned tree-sitter-go grammar (probed via a scratch vitest
 * file, deleted before commit; the dumps are reproduced in task-5-report.md,
 * and the load-bearing ones are pinned by live-parse tests in
 * test/languages.test.ts).
 */

// --------------------------------------------------------------------------
// pattern wrapper (see PatternWrapper in ./types.ts for WHY this exists)
// --------------------------------------------------------------------------

/**
 * Go has no file-scope expression statements, so a bare sink pattern such as
 * `exec.Command($DATA)` is not legal Go at all. The grammar recovers by
 * guessing a type conversion — `(source_file (expression_statement
 * (type_conversion_expression ...)))` — which can never equal the
 * `call_expression` the identical call produces inside a function body. Every
 * Go pattern would therefore compile "successfully" and match nothing
 * (task-1-report.md). Wrapping the pattern in a minimal compilation unit with
 * a function body fixes it at the source.
 *
 * The prelude is the smallest legal Go compilation unit with a body to put the
 * pattern in. `_w` (leading underscore) cannot collide with a metavariable
 * sentinel (`__SCANX_MV_*__`) or an ellipsis sentinel.
 *
 * Both halves are ASCII, so `PRELUDE.length` is the pattern's start index in
 * both JS string units and grammar offsets.
 */
const PATTERN_PRELUDE = "package p\nfunc _w() {\n";
/** Closes the wrapper's function body. The leading newline terminates the
 * pattern's own statement — Go's automatic-semicolon rule needs it, and
 * without it `exec.Command(x)}` is a parse ERROR. */
const PATTERN_EPILOGUE = "\n}\n";

/** The wrapper's function-body node type: the only node allowed to stand in
 * for a pattern whose text spans more than one statement (see `unwrap`). */
const WRAPPER_BODY_TYPE = "block";

/** Go comments are NAMED nodes, so a pattern carrying a trailing `// ...` puts
 * a second child in the wrapper's body. Ignored when deciding whether the
 * pattern is single- or multi-statement. */
const COMMENT_TYPE = "comment";

/**
 * Deepest named node under `from` whose span covers `start`..`end`, found by
 * descending while some named child still CONTAINS the whole span. Siblings
 * are disjoint, so at most one child ever qualifies: the descent is a single
 * path and always terminates.
 */
function deepestCovering(from: TsNode, start: number, end: number): TsNode {
  let node = from;
  for (;;) {
    const child = node.namedChildren.find((c) => c.startIndex <= start && c.endIndex >= end);
    if (!child) return node;
    node = child;
  }
}

const goPatternWrapper: PatternWrapper = {
  /**
   * TRIMS the pattern text before embedding it, and declares the TRIMMED span.
   * A YAML block scalar (`pattern: |`) hands compilePattern a trailing
   * newline; without the trim the declared span would end inside the wrapper's
   * own padding, no node could be span-equal, and `unwrap`'s whole-body
   * fallback below would hand back the wrapper's `block` — a silently wrong
   * root, with no warning anywhere.
   */
  wrap: (patternText) => {
    const trimmed = patternText.trim();
    return {
      source: `${PATTERN_PRELUDE}${trimmed}${PATTERN_EPILOGUE}`,
      patternStart: PATTERN_PRELUDE.length,
      patternEnd: PATTERN_PRELUDE.length + trimmed.length,
    };
  },

  /**
   * Descends from the wrapped root to the node that IS the pattern.
   *
   * Step 1 — the deepest node COVERING the span. For a single-expression or
   * single-statement pattern that is the deepest node whose span EQUALS it,
   * and it is returned:
   *   `exec.Command($DATA)` ->
   *   source_file > function_declaration > block > expression_statement >
   *   call_expression   (expression_statement and call_expression share the
   *   span; the descent keeps going, so the call node wins — exactly the node
   *   type `exec.Command(cmd)` has inside a real Go function).
   * This also generalises the statement-unwrap the non-wrapped path does with
   * its WRAPPERS set, without naming those wrappers: a span-equal parent is
   * always descended through.
   *
   * Step 2 — no span-equal node. Go's grammar has no statement-list node and
   * `block` includes its braces, so anything spanning more than one node stops
   * at the wrapper's own body. Only that body may stand in, and what it stands
   * for depends on how much of it the pattern actually covers:
   *   - exactly one non-comment child in the span: the pattern IS that
   *     construct, with something unstructured beside it (a trailing `// ...`
   *     comment, which is a named sibling in this grammar). Re-descend on that
   *     child's own span so the pattern root is the construct, not the body.
   *   - several: a genuine multi-statement pattern. The body block is the root;
   *     it matches a real block with exactly those statements, since the
   *     matcher compares named children only and ignores the braces.
   *   - none: nothing survived (an empty pattern).  null.
   * Any other stopping node means the pattern escaped the wrapper (a stray
   * `}`); null makes `compilePattern` report it as unparseable.
   *
   * Pure; never throws (see PatternWrapper).
   */
  unwrap: (wrappedRoot, start, end) => {
    const node: TsNode = deepestCovering(wrappedRoot, start, end);
    if (node.startIndex === start && node.endIndex === end) return node;
    if (node.type !== WRAPPER_BODY_TYPE) return null;
    const inSpan = node.namedChildren.filter(
      (c) => c.type !== COMMENT_TYPE && c.startIndex >= start && c.endIndex <= end,
    );
    if (inSpan.length === 1) {
      const only = inSpan[0];
      return deepestCovering(only, only.startIndex, only.endIndex);
    }
    return inSpan.length > 1 ? node : null;
  },
};

// --------------------------------------------------------------------------
// executor
// --------------------------------------------------------------------------

export const goSupport: LanguageSupport = {
  ids: ["go"],
  // Verified: `func f() {}` -> function_declaration; `func (t *T) M() {}` ->
  // method_declaration (name is a field_identifier, not an identifier);
  // `f := func(q string) {}` -> func_literal.
  functionNodeTypes: ["function_declaration", "method_declaration", "func_literal"],
  // field_identifier is the leaf a selector's property and a method
  // declaration's name use, so calleeName() sees `Command` in
  // `exec.Command(...)` and enclosingFunctionName() names a method.
  identifierNodeTypes: ["identifier", "field_identifier"],
  // Plan 12: out-argument sources — rows.Scan(&name) taints name.
  addressOf: { types: ["unary_expression"], operator: "&", operandSelector: "operand" },
  assignmentSpecs: [
    // Verified: `x := r.FormValue("q")` -> short_var_declaration[left=expression_list(identifier),
    // right=expression_list(call_expression)]. BOTH sides are expression_list,
    // including the single-variable case — go never gives a bare identifier
    // here, so binding always goes through destructurePatternTypes below.
    { types: ["short_var_declaration"], lhs: "left", rhs: "right", declares: true },
    // Verified: `y = h()` -> assignment_statement[left=expression_list, right=expression_list].
    { types: ["assignment_statement"], lhs: "left", rhs: "right" },
    // Verified: `var z = k()` -> var_declaration > var_spec[name=identifier
    // (a DIRECT leaf, not a list), value=expression_list(call_expression)].
    // The asymmetry is harmless: `name` is a plain target so bindNames takes
    // its text, and taintOf searches the `value` subtree, so the
    // expression_list wrapper on the right is transparent.
    { types: ["var_spec"], lhs: "name", rhs: "value", declares: true },
  ],
  // expression_list is the LHS of every short_var_declaration and
  // assignment_statement (single-target included), so it must bind; `a, b :=
  // f()` binds both. It also appears on the RIGHT of those nodes, which is
  // harmless: bindNames only ever consults this set for the node named by a
  // spec's `lhs` field.
  destructurePatternTypes: ["expression_list"],
  bindingIdentifierTypes: ["identifier"],
  // `m[i] = v` -> expression_list(index_expression[operand, index]) and
  // `o.f = v` -> expression_list(selector_expression[operand, field]). Neither
  // binds a NAME: `m`, `i`, `o` are reads (the container/key being written
  // into), and `f` is a field, not a variable — so the whole subtree is read
  // context, exactly as python's subscript/attribute specs do. Without this,
  // `o.f = clean` would CLEAR taint on `o`.
  // A parameter's TYPE is a read position too. Ordinary types are already
  // harmless (`func h(r *http.Request)` puts the type in package_identifier /
  // type_identifier leaves, neither of which is in bindingIdentifierTypes),
  // but a FUNC-TYPED parameter nests a whole parameter_list inside the type:
  // `func f(g func(x int))` -> parameter_declaration[name=g,
  // type=function_type > parameter_list > parameter_declaration[name=x]].
  // Without excluding the `type` field, paramBindings would bind `x` as an
  // outer parameter at g's index and seed interprocedural taint onto a name
  // that is not a parameter of f at all. Verified that a multi-name
  // declaration still binds every name: `a, b string` ->
  // parameter_declaration[name=a, name=b, type=string], and only the `type`
  // child is excluded. variadic_parameter_declaration (`xs ...string`) is the
  // same shape under a different node type.
  patternReadSpecs: [
    { types: ["index_expression", "selector_expression"] },
    { types: ["parameter_declaration", "variadic_parameter_declaration"], field: "type" },
  ],
  // Verified by dumping one assignment per literal form: `"s"`, `` `r` ``, 1,
  // 1.5, true, false, nil, 'a'. (0x1f is an int_literal too.)
  literalNodeTypes: [
    "interpreted_string_literal", "raw_string_literal", "int_literal", "float_literal",
    "true", "false", "nil", "rune_literal",
  ],
  // Verified: function_declaration, method_declaration and func_literal all
  // carry their parameter_list under the field "parameters" (a method's
  // RECEIVER is a separate "receiver" field, correctly excluded).
  paramsField: "parameters",
  // Verified: `exec.Command(cmd)` inside a function ->
  // call_expression[function=selector_expression, arguments=argument_list].
  callSpecs: [{ types: ["call_expression"], calleeField: "function", argsField: "arguments" }],
  // Go imports name package paths (`"os/exec"`), never a relative source file,
  // so there is no specifier-to-file mapping to model.
  importSpecs: [],
  requireCalleeNames: [],
  // Same-package files need no import at all, so file-to-file linking rides
  // the taint linker's unique-name index instead of import resolution. Written
  // out rather than via sameDirectoryResolver(): go's reason is "the package,
  // not the directory listing" and a future go resolver would key off the
  // module path, not a same-directory extension probe.
  resolveImport: () => null,
  testFilePattern: /_test\.go$/,
  // Call arguments are flat in go, but each element of a composite literal is
  // wrapped in `literal_element`, so a pattern's `...` inside `T{...}` parses
  // one level down; declaring it lets `tls.Config{..., InsecureSkipVerify: true, ...}`
  // match the keyed element anywhere in a longer literal (Plan 8 Task 3; see
  // argWrapperTypes in types.ts).
  // `expression_statement`: a `...;` statement in a pattern block is zero-or-more statements (Plan 9 Task 1).
  // `field_declaration`: `struct { ... }` in a pattern is zero-or-more fields (Plan 12 final review I8).
  argWrapperTypes: ["literal_element", "expression_statement", "field_declaration"],
  routeSpecs: [
    {
      // gin / echo / chi-style: r.POST("/p", mw, handler)
      kind: "call", framework: "gin", types: ["call_expression"],
      methodSelector: ["function", "field"], receiverSelector: ["function", "operand"], argsSelector: "arguments",
      methods: { GET: ["GET"], POST: ["POST"], PUT: ["PUT"], PATCH: ["PATCH"], DELETE: ["DELETE"], Any: ["ANY"] },
      // r.Use(mw) guards later routes on r; admin := r.Group("/admin", mw) prefixes and guards admin's routes.
      scopeGuardMethod: "Use",
      groups: {
        members: "receiver", types: ["call_expression"], nameSelector: ["function", "field"],
        receiverSelector: ["function", "operand"], argsSelector: "arguments", methods: ["Group"],
      },
      // httprouter-style registrations wrap the handler: r.GET(p, mw.AuthCheck(h))
      middleGuards: true, wrapperGuards: true, ignoreWrappers: ["http.HandlerFunc", "HandlerFunc"],
    },
    {
      // chi: r.Post("/p", handler). The mixed-case names are also HTTP client
      // methods (http.Post, client.R().Post), so the receiver must look like a router.
      // Limit: an inline-middleware registration r.With(mw).Post("/p", h) is not a
      // route (its receiver text `r.With(mw)` fails the regex; the spec has no
      // receiver-chain unwrapping), so such routes are neither flagged nor guarded.
      kind: "call", framework: "chi", types: ["call_expression"],
      methodSelector: ["function", "field"], receiverSelector: ["function", "operand"], argsSelector: "arguments",
      receiver: "^(r|router|mux|[A-Za-z_]*(Router|router|Mux|mux))$",
      methods: { Get: ["GET"], Post: ["POST"], Put: ["PUT"], Patch: ["PATCH"], Delete: ["DELETE"] },
      scopeGuardMethod: "Use",
      groups: {
        members: "receiver", types: ["call_expression"], nameSelector: ["function", "field"],
        receiverSelector: ["function", "operand"], argsSelector: "arguments", methods: ["Group", "Route"],
      },
      middleGuards: true, wrapperGuards: true, ignoreWrappers: ["http.HandlerFunc", "HandlerFunc"],
    },
    {
      // net/http and gorilla/mux: HandleFunc("/p", auth(h)), .Methods("POST")
      kind: "call", framework: "net/http", types: ["call_expression"],
      methodSelector: ["function", "field"], argsSelector: "arguments",
      methods: { HandleFunc: ["ANY"], Handle: ["ANY"] },
      // Go 1.22 ServeMux patterns: "POST /items".
      pathMethodPrefix: true,
      wrapperGuards: true, ignoreWrappers: ["http.HandlerFunc", "HandlerFunc"],
      chain: { types: ["call_expression"], nameSelector: ["function", "field"], argsSelector: "arguments", ops: { Methods: "methods" } },
    },
  ],
  // `a.b`: the object is the first named child (taint.field-reads-clean, Plan 13).
  memberAccessTypes: ["selector_expression"],
  commentTypes: ["comment"],
  patternWrapper: goPatternWrapper,
  // A tagged struct field (`$F $T` plus a raw-string tag) is only legal inside a struct type (Plan 12 Task 9).
  declarationWrappers: [spanWrapper(/^\w+\s+[\w.*[\]]+\s+`[^`]*`$/, "package scanx\ntype ScanxPattern struct {\n", "\n}\n")],
};
