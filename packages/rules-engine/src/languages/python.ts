import type { Decoration, LanguageSupport } from "./types.js";
import type { TsNode } from "../ast.js";
import { spanWrapper } from "./span-wrapper.js";

/** Trailing identifier segment of a (dotted / scoped) name. */
const lastName = (text: string): string => /([A-Za-z_$][\w$]*)\s*$/.exec(text)?.[1] ?? text;

/**
 * Decorators of a function (`decorated_definition > decorator`), plus FastAPI
 * `Depends(x)` parameter defaults as guard-only pseudo-decorations. Verified:
 * `@app.route('/t', methods=['POST'])` -> decorator(call(function: attribute,
 * arguments: argument_list(string, keyword_argument(name, value))));
 * `@login_required` -> decorator(identifier).
 */
function pythonDecorations(unit: TsNode): Decoration[] {
  const out: Decoration[] = [];
  const parent = unit.parent;
  if (parent?.type === "decorated_definition") {
    for (const d of parent.namedChildren) {
      if (d.type !== "decorator") continue;
      const expr = d.namedChildren[0];
      if (!expr) continue;
      if (expr.type === "call") {
        const fn = expr.childForFieldName("function");
        const args = expr.childForFieldName("arguments")?.namedChildren ?? [];
        out.push({
          name: lastName(fn?.text ?? ""), fromClass: false,
          args: args.map((a) => a.type === "keyword_argument"
            ? { key: a.childForFieldName("name")?.text ?? null, node: a.childForFieldName("value") ?? a }
            : { key: null, node: a }),
        });
      } else out.push({ name: lastName(expr.text), args: [], fromClass: false });
    }
  }
  // Phase 5: a Django class-based view's handler method inherits the class's
  // guards — its mixins (LoginRequiredMixin, PermissionRequiredMixin), class
  // decorators (`@method_decorator(login_required, name="dispatch")` names its
  // first argument) and DRF `permission_classes` / `authentication_classes`.
  const cls = enclosingClass(unit);
  if (cls) {
    for (const b of cls.childForFieldName("superclasses")?.namedChildren ?? []) {
      if (b.type !== "keyword_argument") out.push({ name: lastName(b.text), args: [], fromClass: true });
    }
    if (cls.parent?.type === "decorated_definition") {
      for (const d of cls.parent.namedChildren) {
        const expr = d.type === "decorator" ? d.namedChildren[0] : undefined;
        if (!expr) continue;
        const inner = expr.type === "call" && lastName(expr.childForFieldName("function")?.text ?? "") === "method_decorator"
          ? expr.childForFieldName("arguments")?.namedChildren[0] : undefined;
        out.push({ name: inner ? inner.text : lastName(expr.type === "call" ? expr.childForFieldName("function")?.text ?? "" : expr.text), args: [], fromClass: true });
      }
    }
    for (const st of cls.childForFieldName("body")?.namedChildren ?? []) {
      const a = st.type === "expression_statement" ? st.namedChildren[0] : undefined;
      const lhs = a?.type === "assignment" ? a.childForFieldName("left")?.text ?? "" : "";
      if (/^(permission_classes|authentication_classes)$/.test(lhs)) out.push({ name: lhs, args: [], fromClass: true });
    }
  }
  for (const p of unit.childForFieldName("parameters")?.namedChildren ?? []) {
    const v = p.childForFieldName("value");
    if (v?.type !== "call" || lastName(v.childForFieldName("function")?.text ?? "") !== "Depends") continue;
    const dep = v.childForFieldName("arguments")?.namedChildren[0];
    if (dep) out.push({ name: dep.text, args: [], fromClass: false, guardOnly: true });
  }
  return out;
}

/** The class whose body directly defines `unit` (a method), else null. */
function enclosingClass(unit: TsNode): TsNode | null {
  let p = unit.parent;
  if (p?.type === "decorated_definition") p = p.parent;
  return p?.type === "block" && p.parent?.type === "class_definition" ? p.parent : null;
}

/** Django's method-restricting view decorators (the `django` route spec's route names). */
const DJANGO_VIEW_DECORATORS: Record<string, string[]> = {
  require_POST: ["POST"], require_GET: ["GET"], require_safe: ["GET"], require_http_methods: ["ANY"], api_view: ["GET"],
};
/** Django generic class-based views: their `get` method serves the view's GET requests. */
const DJANGO_CBV_BASES = /^(View|TemplateView|ListView|DetailView|FormView|CreateView|UpdateView|DeleteView|RedirectView|ArchiveIndexView)$/;

/**
 * Phase 5: a Django view's URL lives in urls.py, so the view is routed by its
 * NAME — `/login_view` for a function view carrying a method-restricting
 * decorator, `/AdminDashboardView` for the `get` handler of a class deriving
 * from a Django generic view in this file. Path rules (`path-matches`) then
 * match the view name. Anything else is not a Django view: null.
 */
function djangoConventionalRoute(unit: TsNode): { path: string } | null {
  const name = unit.childForFieldName("name")?.text ?? "";
  const cls = enclosingClass(unit);
  if (cls) {
    if (name !== "get") return null;
    const bases = (cls.childForFieldName("superclasses")?.namedChildren ?? []).map((b) => lastName(b.text));
    return bases.some((b) => DJANGO_CBV_BASES.test(b)) ? { path: `/${cls.childForFieldName("name")?.text ?? ""}` } : null;
  }
  if (unit.parent?.type !== "decorated_definition") return null;
  const routed = unit.parent.namedChildren.some((d) => {
    const expr = d.type === "decorator" ? d.namedChildren[0] : undefined;
    const callee = expr?.type === "call" ? expr.childForFieldName("function")?.text ?? "" : expr?.text ?? "";
    return DJANGO_VIEW_DECORATORS[lastName(callee)] !== undefined;
  });
  return routed && name ? { path: `/${name}` } : null;
}

export const pythonSupport: LanguageSupport = {
  ids: ["python"],
  functionNodeTypes: ["function_definition"],
  identifierNodeTypes: ["identifier"],
  // `for x in it:` binds x from the iterable (for_statement has left/right fields).
  assignmentSpecs: [
    { types: ["assignment"], lhs: "left", rhs: "right", declares: true },
    { types: ["for_statement"], lhs: "left", rhs: "right", declares: true },
  ],
  destructurePatternTypes: ["pattern_list", "tuple_pattern"],
  bindingIdentifierTypes: ["identifier"],
  // Verified against real parse output: `a, obj[k] = x` and `a, o.f = x` put a
  // subscript / attribute inside the pattern list. Neither binds a NAME — every
  // identifier under them (`obj`, `k`, `o`, `f`) is a read, so the whole subtree
  // is read context. (`a, *rest = x` uses list_splat_pattern, which DOES bind.)
  // Parameter positions verified against real parse output (task-6 pre-flight
  // probe): `def f(b=CONST)` -> default_parameter[name=binding,
  // value=identifier READ]; `def f(a: Foo)` -> typed_parameter whose `type`
  // child holds identifiers that name a TYPE, never a parameter.
  patternReadSpecs: [
    { types: ["subscript", "attribute"] },
    { types: ["default_parameter", "typed_default_parameter"], field: "value" },
    { types: ["type"] },
  ],
  literalNodeTypes: ["string", "integer", "float", "true", "false", "none"],
  paramsField: "parameters",
  // Plan 12: route handler parameters (flask/django path parameters, FastAPI
  // body / query models) are request data, except injected dependencies and
  // the request object itself (its attributes are sources already).
  handlerParamSources: {
    paramTypes: ["identifier", "typed_parameter", "default_parameter", "typed_default_parameter"],
    typeSelector: "type", defaultSelector: "value",
    annotationTypes: [], annotationName: "name",
    // Typed scalars cannot carry an injection payload (final review I1).
    excludeTypes: /^(Request|Response|BackgroundTasks|Session|AsyncSession|WebSocket|HTTPConnection|int|float|bool|UUID|date|datetime|time|timedelta|Decimal)$/,
    // FastAPI `Annotated[T, Depends(...)]` (final review I2).
    excludeTypeText: /\b(Depends|Security)\(/,
    excludeAnnotations: [],
    excludeDefaults: /^(Depends|Security)\(/,
    excludeNames: /^(self|cls|request)$/,
  },
  callSpecs: [{ types: ["call"], calleeField: "function", argsField: "arguments" }],
  importSpecs: [],
  requireCalleeNames: [],
  // v1: Python import resolution is opaque (no fs-free static resolver yet);
  // the taint engine treats python imports as boundary crossings until a
  // later plan adds module-path resolution.
  resolveImport: () => null,
  testFilePattern: /^(test_.*|.*_test|conftest)\.py$/,
  // Call arguments are flat, but a `...` STATEMENT in a pattern body parses as
  // `expression_statement > identifier` and a `@...` decorator slot as
  // `decorator > identifier`; declaring both makes them zero-or-more, so
  // `@...\n@csrf_exempt\n@...\ndef $F(...):\n    ...` matches the decorator
  // among any others, over a body of any length (Plan 8 Task 4; see
  // argWrapperTypes in types.ts).
  argWrapperTypes: ["decorator", "expression_statement"],
  // Depth phase 5: a dict ENTRY (`"autoescape": False`) is only legal inside a
  // dict literal, and Python has no `...` dict element, so a string-keyed pair
  // pattern compiles inside `{ }` to the pair itself — matching that entry in a
  // dict of any size (Django TEMPLATES OPTIONS).
  declarationWrappers: [spanWrapper(/^(["'])[\w-]+\1\s*:\s*[^:]+$/, "{", "}")],
  // Flask / FastAPI route decorators, and Django's method-restricting view
  // decorators (a Django path lives in urls.py; the view is still a handler).
  routeSpecs: [
    { kind: "decorated", framework: "flask", routes: { route: ["GET"] }, methodsKeys: ["methods"], pathKeys: ["rule"] },
    {
      // Flask 2 shortcuts and FastAPI share these names.
      kind: "decorated", framework: "flask-or-fastapi",
      routes: { get: ["GET"], post: ["POST"], put: ["PUT"], patch: ["PATCH"], delete: ["DELETE"], api_route: ["ANY"] },
      methodsKeys: ["methods"], pathKeys: ["path"],
    },
    {
      // Phase 5: `conventional` gives a decorated view its name as the path and
      // routes a Django class-based view's `get` method (djangoConventionalRoute).
      kind: "decorated", framework: "django",
      routes: DJANGO_VIEW_DECORATORS,
      conventional: { methods: ["GET"] },
    },
  ],
  handlerDecorations: pythonDecorations,
  conventionalRoute: djangoConventionalRoute,
  // comparison_operator names its field `operators` (plural): compare the tokens.
  operatorNodeTypes: ["comparison_operator"],
  // `a.b`: the object is the first named child (taint.field-reads-clean, Plan 13).
  memberAccessTypes: ["attribute"],
  commentTypes: ["comment"],
};
