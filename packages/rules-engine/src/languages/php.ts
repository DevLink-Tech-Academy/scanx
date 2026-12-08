import type { Decoration, LanguageSupport, PatternWrapper } from "./types.js";
import type { TsNode } from "../ast.js";
import { relativeResolver } from "./shared.js";
import { spanWrapper } from "./span-wrapper.js";

/**
 * Every node type and field name below is verified against real parse output
 * from this repo's pinned tree-sitter-php grammar (probed via a scratch
 * vitest file, deleted before commit; the dumps are reproduced in
 * task-7-report.md).
 */

// --------------------------------------------------------------------------
// pattern wrapper (see PatternWrapper in ./types.ts for WHY this exists)
// --------------------------------------------------------------------------

/**
 * PHP source that is not inside a `<?php ... ?>` tag is HTML/text, not code:
 * a bare pattern such as `system($DATA)` parses as an opaque `text` node with
 * no structure at all (task-1-report.md). Unlike Go, PHP does not need a
 * function-body compilation unit to make ordinary statements legal — every
 * pattern this pack uses (`system($DATA)`, `$_GET[$X]`, `$DB->query($DATA)`,
 * `include($DATA)`, `md5($X)`) is already legal directly inside `<?php ...`
 * at file scope (verified: `program(php_tag, expression_statement(...))`,
 * `hasError=false`, with NO trailing `;` needed — PHP's grammar accepts an
 * un-terminated final statement at EOF). So the wrapper here is the smallest
 * possible one: just the open tag.
 */
const PATTERN_PRELUDE = "<?php ";

/**
 * Deepest named node under `from` whose span covers `start`..`end` (same
 * helper as go.ts's `deepestCovering` — descent is a single path since
 * siblings are disjoint, so it always terminates).
 */
function deepestCovering(from: TsNode, start: number, end: number): TsNode {
  let node = from;
  for (;;) {
    const child = node.namedChildren.find((c) => c.startIndex <= start && c.endIndex >= end);
    if (!child) return node;
    node = child;
  }
}

const phpPatternWrapper: PatternWrapper = {
  /**
   * TRIMS the pattern text before embedding it, and declares the TRIMMED
   * span (see go.ts's identical trap: a YAML block scalar hands
   * `compilePattern` a trailing newline; deriving the span from the raw
   * text length would point past what was actually embedded).
   */
  wrap: (patternText) => {
    const trimmed = patternText.trim();
    return {
      source: `${PATTERN_PRELUDE}${trimmed}`,
      patternStart: PATTERN_PRELUDE.length,
      patternEnd: PATTERN_PRELUDE.length + trimmed.length,
    };
  },
  /**
   * Every pattern this pack needs is a single expression directly under
   * `program`'s `expression_statement` (or, for `include`/`require`, an
   * `include_expression`-shaped construct at the same position) — one
   * document, one statement, no multi-statement or trailing-comment case to
   * fall back on (unlike go.ts, which needs a function-body wrapper and
   * therefore a body-level fallback). The deepest node whose span EQUALS the
   * declared pattern span IS the pattern's own root; anything else (the
   * pattern text did not round-trip — e.g. it escaped as a stray token) is
   * reported as uncompilable rather than guessed at.
   */
  unwrap: (wrappedRoot, start, end) => {
    const node = deepestCovering(wrappedRoot, start, end);
    return node.startIndex === start && node.endIndex === end ? node : null;
  },
};

// --------------------------------------------------------------------------
// Symfony attribute routes (depth phase 5)
// --------------------------------------------------------------------------

/** Trailing segment of a (namespace-qualified) name. */
const phpLastName = (text: string): string => /([A-Za-z_][\w]*)\s*$/.exec(text)?.[1] ?? text;

/** HTTP verbs a rule's `methods` filter treats as state-changing. */
const WRITE_VERBS = /^["'](POST|PUT|PATCH|DELETE)["']$/i;

/**
 * The value node of one attribute argument. A `methods: ['GET', 'POST']` array
 * holds `array_element_initializer` wrappers that the route model's method reader
 * does not look through, so the array is reduced to ONE of its strings: the first
 * state-changing verb, else the first element (a multi-verb route keeps its write
 * verb; its read verb is dropped — documented limit).
 */
function phpAttrValue(v: TsNode): TsNode {
  if (v.type !== "array_creation_expression") return v;
  const strs = v.namedChildren.map((e) => e.namedChildren[0]).filter((s): s is TsNode => s !== undefined && s.type === "string");
  return strs.find((s) => WRITE_VERBS.test(s.text)) ?? strs[0] ?? v;
}

/**
 * Attributes on a declaration. Verified: `#[Route('/x', methods: ['POST'])]` ->
 * attributes: attribute_list(attribute_group(attribute(name, parameters: arguments(
 * argument(string), argument(name: name "methods", array_creation_expression))))).
 */
function phpAttributes(decl: TsNode, fromClass: boolean): Decoration[] {
  const out: Decoration[] = [];
  const list = decl.childForFieldName("attributes");
  if (!list) return out;
  for (const group of list.namedChildren) {
    for (const a of group.namedChildren) {
      if (a.type !== "attribute") continue;
      const nameNode = a.namedChildren[0];
      if (!nameNode) continue;
      const params = a.childForFieldName("parameters");
      out.push({
        name: phpLastName(nameNode.text), fromClass,
        args: (params?.namedChildren ?? []).filter((x) => x.type === "argument").map((x) => {
          const key = x.childForFieldName("name");
          const value = x.namedChildren[x.namedChildCount - 1] ?? x;
          return { key: key && key !== value ? key.text : null, node: phpAttrValue(value) };
        }),
      });
    }
  }
  return out;
}

/** In-handler guard idioms of a Symfony controller: `$this->denyAccessUnlessGranted(..)` /
 * `$this->isGranted(..)` calls and an injected rate limiter (`RateLimiterFactory $limiter`). */
const SYMFONY_GUARD_CALLS = new Set(["denyAccessUnlessGranted", "isGranted"]);
function phpHandlerGuards(unit: TsNode): Decoration[] {
  const out: Decoration[] = [];
  for (const p of unit.childForFieldName("parameters")?.namedChildren ?? []) {
    const type = p.childForFieldName("type");
    if (type && /RateLimiter/.test(type.text)) out.push({ name: phpLastName(type.text.replace(/^\?/, "")), args: [], fromClass: false, guardOnly: true });
  }
  const body = unit.childForFieldName("body");
  if (!body) return out;
  const stack: TsNode[] = [body];
  while (stack.length > 0) {
    const n = stack.pop()!;
    if (n.type === "member_call_expression" && n.childForFieldName("object")?.text === "$this") {
      const name = n.childForFieldName("name")?.text ?? "";
      if (SYMFONY_GUARD_CALLS.has(name) && !out.some((d) => d.name === name)) out.push({ name, args: [], fromClass: false, guardOnly: true });
    }
    for (const c of n.namedChildren) stack.push(c);
  }
  return out;
}

/** A controller method's own attributes, its class's attributes, and its in-handler guards. */
function phpDecorations(unit: TsNode): Decoration[] {
  if (unit.type !== "method_declaration") return [];
  const out = phpAttributes(unit, false);
  // A method with no attribute at all is never a Symfony route: skip the body walk.
  if (out.length === 0) return out;
  let cls: TsNode | null = unit.parent;
  while (cls && cls.type !== "class_declaration") cls = cls.parent;
  if (cls) out.push(...phpAttributes(cls, true));
  out.push(...phpHandlerGuards(unit));
  return out;
}

// --------------------------------------------------------------------------
// executor
// --------------------------------------------------------------------------

export const phpSupport: LanguageSupport = {
  ids: ["php"],
  // Verified: `function f($x) {}` -> function_definition; `class C { function
  // m($a) {} }` -> method_declaration; `function($x) { ... }` -> anonymous_
  // function_creation_expression; `fn($x) => $x` -> arrow_function.
  functionNodeTypes: [
    "function_definition", "method_declaration",
    "anonymous_function_creation_expression", "arrow_function",
  ],
  // "name" is the bare identifier leaf (function/method/class names, a
  // function_call_expression's callee, a member_call's method name).
  // "variable_name" is the $-sigil node WRAPPING a "name" child — see the
  // long comment on bindingIdentifierTypes below for why it is listed here
  // too even though (verified) it is NEVER itself a leaf.
  identifierNodeTypes: ["name", "variable_name"],
  assignmentSpecs: [
    // Verified: `$cmd = $_GET['c'];` -> assignment_expression[left=variable_name,
    // right=subscript_expression]. `list($a,$b) = f();` and `[$a,$b] = f();`
    // BOTH produce assignment_expression[left=list_literal, ...] (verified:
    // the short-array-destructuring form reuses the SAME list_literal node
    // type as `list(...)`, not array_creation_expression).
    { types: ["assignment_expression"], lhs: "left", rhs: "right", declares: true },
  ],
  // list_literal is the genuine multi-name destructuring target
  // (`list($a,$b) = ...` and `[$a,$b] = ...` both parse to it).
  //
  // "variable_name" is ALSO listed here, and this needs a full explanation
  // because it looks wrong at a glance (a plain `$cmd = ...` binds exactly
  // ONE name, not "multiple") — it is a targeted, verified fix for a taint
  // engine assumption PHP is the first language to violate.
  //
  // THE TRAP. Every other supported grammar's plain (non-destructured)
  // assignment target is itself a genuine LEAF node (namedChildCount === 0):
  // TS/JS/Java/Python's `identifier`, Go's `identifier`. taint.ts's `bindNames`
  // therefore safely takes `lhs.text` directly for the non-destructuring case
  // (taint.ts:411) — the whole node's text already IS the leaf text a later
  // read will look up via `ast.ts`'s language-neutral node index, whose
  // "leaf" is BY DEFINITION `namedChildCount === 0` (ast.ts:210,
  // buildNodeIndex).
  //
  // PHP's `variable_name` breaks that assumption: `$cmd` parses as
  // `variable_name[name: "cmd"]` — the `$` sigil is part of `variable_name`'s
  // OWN span (`variable_name.text === "$cmd"`), but `variable_name` has ONE
  // named child (`name`, text `"cmd"`, no `$`) and is therefore NEVER a leaf
  // itself (verified: `namedChildCount === 1` for every `$x` occurrence,
  // assignment target and call argument alike). So the leaf `buildNodeIndex`
  // actually records for `$cmd` — anywhere `$cmd` appears, including as a
  // sink call's argument — is the inner `name` node, text `"cmd"` (NO `$`).
  //
  // Without this entry, `bindNames($cmd = ...)` would key the tainted map on
  // `"$cmd"` (via the `lhs.text` fallback) while every later read of `$cmd`
  // looks itself up as `"cmd"` (via the leaf index) — a permanent mismatch
  // that silently breaks taint propagation through the single most common PHP
  // idiom (`$id = $_GET['id']; ...; query($id);`) without any error or
  // warning. Verified directly: a probe with this entry OMITTED reproduces
  // exactly that failure (see task-7-report.md); WITH it, `bindNames` routes
  // `variable_name` through `bindingLeafNames` (ast.ts:51) instead of the raw
  // `lhs.text` fallback, which descends past the sigil to the same `name` leaf
  // a later read finds — "cmd" both times.
  //
  // Consulted in exactly one other place (taint.ts:436, `objectSourceOf`'s
  // "second chance" for a destructuring LHS whose RHS is a bare source
  // object): harmless here, since no php source clause in this pack's pattern
  // text is member-shaped with a trailing `.$NAME` (php superglobals are
  // SUBSCRIPTS — `$_GET[$X]` — never `.$NAME` property access), so
  // `sourceObjects` is always empty for php and that extra check is always a
  // no-op.
  destructurePatternTypes: ["list_literal", "variable_name"],
  // Both types feed bindingLeafNames (ast.ts), which only ever collects a
  // TRUE leaf (namedChildCount === 0): "variable_name" never itself qualifies
  // (see above) so is inert there, but keeping both alongside
  // identifierNodeTypes documents the grammar fact in one place rather than
  // splitting it across two lists for no functional reason.
  bindingIdentifierTypes: ["variable_name", "name"],
  // No read-position sub-specs needed: a simple_parameter's `type` child is a
  // DIFFERENT node type (primitive_type/named_type/optional_type) from its
  // `name` child (variable_name), so a typed parameter's type never collides
  // with bindingIdentifierTypes on its own (verified against
  // `function f(string $a, Foo $b, $c = FOO, int ...$d, ?Bar $e = null)`); a
  // parameter's default_value (`$c = FOO`, `$e = null`) is a sibling FIELD
  // ("default_value"), not nested inside the bound name's own subtree, so it
  // is never walked into by bindingLeafNames in the first place.
  patternReadSpecs: [],
  // Verified against real parse output, one literal form each: 'x' -> string,
  // "x" -> encapsed_string, 1 -> integer, 1.5 -> float, true/false -> BOTH
  // parse to node type "boolean" (not separate true/false node types), null
  // -> null, heredoc -> heredoc.
  literalNodeTypes: ["string", "encapsed_string", "integer", "float", "boolean", "null", "heredoc"],
  // Verified: function_definition, method_declaration, anonymous_function_
  // creation_expression and arrow_function all carry their parameter list
  // under field "parameters" (simple_parameter/variadic_parameter/property_
  // promotion_parameter children).
  paramsField: "parameters",
  callSpecs: [
    // Verified: `system($DATA)` -> function_call_expression[function: name,
    // arguments: arguments(argument(...))].
    { types: ["function_call_expression"], calleeField: "function", argsField: "arguments" },
    // Verified: `$db->query($a)` -> member_call_expression[object:
    // variable_name, name: name "query", arguments: arguments(...)].
    { types: ["member_call_expression"], calleeField: "name", argsField: "arguments" },
    // object_creation_expression (`new Foo($a)`) verified to carry NO field
    // name for its callee at all (childForFieldName returned null for every
    // candidate field name tried, including "function"/"name"/"type"; its
    // named children are simply [name, arguments], purely positional). This
    // is NOT the same situation java's own object_creation_expression note
    // describes: java KEPT its entry, because java's `new X(...)` at least
    // has a "type" field to put in calleeField (it only loses identifierNodeTypes
    // coverage on that field's leaf type). php has no field at all to give
    // CallSpec's mandatory calleeField, so there is no degraded form to keep —
    // the entry is DROPPED entirely, per the brief's own fallback instruction,
    // not merely weakened. Not needed by this pack's rules (no `new $X(...)`
    // -shaped sink); its only real cost is interprocedural: `new Foo($tainted)`
    // gets no calleeName-keyed call-arg summary. Documented v1 boundary, not a bug.
  ],
  // php's `use` statement is for NAMESPACE imports (class/function aliasing),
  // never a relative source-file path, so there is no import-statement
  // specifier field to model — same posture as go/java's importSpecs: [].
  importSpecs: [],
  // include/require/include_once/require_once are PHP LANGUAGE CONSTRUCTS
  // (node types include_expression / require_expression / include_once_
  // expression / require_once_expression), not call-shaped nodes: verified
  // they carry NO field name for their operand (an unparenthesized operand is
  // a direct positional child; a parenthesized one adds a positional
  // parenthesized_expression wrapper — neither is reachable via a `CallSpec`'s
  // calleeField/argsField or an `ImportSpec`'s specifierField). So unlike JS's
  // `require("./x")`, which IS call-shaped and reachable through
  // requireCalleeNames + callSpecs (summary.ts's collectImportSpecifiers),
  // nothing in the current LanguageSupport contract can express a php
  // include/require target as an import specifier — listing names here would
  // be dead configuration (collectImportSpecifiers only consults
  // requireCalleeNames THROUGH support.callSpecs, and none of php's callSpecs
  // types are the include/require node types). Left empty and documented
  // rather than populated with names that can never match; recorded as a
  // ruling request in task-7-report.md rather than inventing a new
  // engine-level "positional specifier" mechanism to force it. The php.
  // file-inclusion RULE still works: its taint sink patterns
  // (`include($DATA)` etc.) match include_expression nodes directly and
  // structurally (clauseMatches), which needs no callSpec at all — only
  // cross-file linking of an include target to another scanned file is out of
  // reach for now.
  requireCalleeNames: [],
  // include/require use file paths (when they use a literal at all), so this
  // is wired for when a future callSpec-independent path collects them; see
  // the requireCalleeNames comment above for why nothing currently feeds it a
  // specifier. Adjusted from the brief's `relativeResolver([".php"])`: unlike
  // a TS import specifier, a php include/require literal conventionally
  // ALREADY carries its extension (`require 'lib/dao.php';`, not `require
  // 'lib/dao';`), so "" must be probed FIRST (an already-suffixed specifier
  // matches verbatim) with ".php" only as the fallback for the less common
  // extension-omitted form — same "" -first ordering the TS executor's own
  // probe list uses, for the same reason.
  resolveImport: relativeResolver(["", ".php"]),
  testFilePattern: /Test\.php$/,
  // tree-sitter-php wraps every call argument in its own `argument` node
  // (`arguments > argument > variable_name`), exactly like csharp, so a
  // pattern's `...` parses inside one of those wrappers; see argWrapperTypes in
  // types.ts. Without this, `f($X, ...)` never matched in php (probed, Plan 7).
  // `array_element_initializer` is the same idea one level over: each element
  // of an array literal, so `[..., 'verify' => false, ...]` matches the pair
  // anywhere in a longer array (Plan 8 Task 3).
  // `expression_statement`: a `...;` statement in a pattern block is zero-or-more statements (Plan 9 Task 1).
  argWrapperTypes: ["argument", "array_element_initializer", "expression_statement"],
  routeSpecs: [{
    kind: "call", framework: "laravel", types: ["scoped_call_expression"],
    methodSelector: "name", receiverSelector: "scope", receiver: "^Route$", argsSelector: "arguments",
    methods: { get: ["GET"], post: ["POST"], put: ["PUT"], patch: ["PATCH"], delete: ["DELETE"], any: ["ANY"] },
    chain: { types: ["member_call_expression"], nameSelector: "name", argsSelector: "arguments", ops: { middleware: "guard" } },
    // Route::group(['middleware' => 'auth', 'prefix' => 'admin'], fn) and
    // Route::middleware('auth')->prefix('admin')->group(fn): the closure's routes join.
    groups: {
      members: "closure", types: ["scoped_call_expression", "member_call_expression"], nameSelector: "name",
      argsSelector: "arguments", methods: ["group"], ops: { middleware: "guard", prefix: "prefix" },
      guardKeys: ["middleware"], prefixKeys: ["prefix"],
    },
  }, {
    // Slim (depth phase 5): $app->post('/x', handler)->add($mw). Receiver-anchored
    // to the documented `$app` so an HTTP client ($client->post('/x', [...])) is
    // never a route; `->add(...)` on the route or its group and `$app->add(...)`
    // before it are its middleware.
    kind: "call", framework: "slim", types: ["member_call_expression"],
    methodSelector: "name", receiverSelector: "object", receiver: "^\\$app$", argsSelector: "arguments",
    methods: { get: ["GET"], post: ["POST"], put: ["PUT"], patch: ["PATCH"], delete: ["DELETE"], any: ["ANY"] },
    // `add` is a generic installer: the guard is WHAT it adds (arg-guard: `new AuthMiddleware()`
    // -> AuthMiddleware, `$authMw` -> authMw), so `->add(new CorsMiddleware())` guards nothing.
    scopeGuardMethod: "add", scopeGuardIdentity: true,
    chain: { types: ["member_call_expression"], nameSelector: "name", argsSelector: "arguments", ops: { add: "arg-guard" } },
    groups: {
      members: "closure", types: ["member_call_expression"], nameSelector: "name", receiverSelector: "object",
      argsSelector: "arguments", methods: ["group"], ops: { add: "arg-guard" },
    },
  }, {
    // Symfony (depth phase 5): #[Route('/x', methods: ['POST'])] controller actions;
    // a class-level #[Route('/prefix')] prefixes them, every other attribute
    // (#[IsGranted], #[Security]) and the in-handler guards are guards.
    kind: "decorated", framework: "symfony",
    routes: { Route: ["ANY"] }, methodsKeys: ["methods"], pathKeys: ["path"], prefixDecorations: ["Route"],
  }],
  handlerDecorations: phpDecorations,
  // `a.b`: the object is the first named child (taint.field-reads-clean, Plan 13).
  memberAccessTypes: ["member_access_expression"],
  commentTypes: ["comment"],
  patternWrapper: phpPatternWrapper,
  // A class property (`protected $hidden = [...];`) is only legal inside a class (Plan 12 Task 9).
  declarationWrappers: [spanWrapper(/^(public|protected|private|var)\s+(static\s+)?\$\w+/, "<?php\nclass ScanxPattern {\n", "\n}\n")],
  // PHP's own `$NAME` variable syntax collides with scanx's `$NAME`
  // metavariable sentinel (a php rule cannot express a literal PHP variable
  // whose name happens to look like a metavariable — see the PHP NOTE on
  // schema.ts's PatternClause). Consulted by loader.ts's language-neutral
  // metavar-collision lint instead of a hardcoded `languages[0] === "php"`
  // check.
  metavarSigilCollides: true,
  // `$Q = $S`: an assignment target must be a variable (see types.ts).
  metavarSigilRetry: true,
};
