import type { Decoration, LanguageSupport } from "./types.js";
import type { TsNode } from "../ast.js";
import { relativeResolver } from "./shared.js";

/** Trailing identifier segment of a (dotted) name, with any call / `new` removed. */
const lastName = (text: string): string =>
  /([A-Za-z_$][\w$]*)\s*$/.exec(text.replace(/^new\s+/, "").replace(/[(<][\s\S]*$/, ""))?.[1] ?? text;

/** Class decorators whose presence makes the class's decorated methods routes (NestJS, routing-controllers). */
const CONTROLLER_DECORATORS = new Set(["Controller", "JsonController"]);
/** Decorators whose arguments are guard classes (NestJS `@UseGuards(AuthGuard('jwt'), RolesGuard)`). */
const GUARD_LIST_DECORATORS = new Set(["UseGuards"]);

/**
 * One `decorator` node as Decorations. Verified shapes: `@Post('x')` ->
 * decorator > call_expression[function=identifier, arguments];
 * `@Public` -> decorator > identifier; an object argument
 * (`@Controller({ path: 'x' })`) gives one keyed argument per pair. The guard
 * classes of `@UseGuards(...)` also become guard-only decorations of their own name.
 */
function tsDecoration(d: TsNode, fromClass: boolean): Decoration[] {
  const inner = d.namedChildren[0];
  if (!inner) return [];
  const call = inner.type === "call_expression" ? inner : null;
  const name = lastName((call ? call.childForFieldName("function") : inner)?.text ?? "");
  const args: Decoration["args"] = [];
  for (const a of call?.childForFieldName("arguments")?.namedChildren ?? []) {
    if (a.type === "object") {
      for (const p of a.namedChildren) {
        if (p.type !== "pair") continue;
        const k = p.childForFieldName("key"), v = p.childForFieldName("value");
        if (k && v) args.push({ key: k.text.replace(/^["'`]|["'`]$/g, ""), node: v });
      }
    } else args.push({ key: null, node: a });
  }
  const out: Decoration[] = [{ name, args, fromClass }];
  if (GUARD_LIST_DECORATORS.has(name)) {
    for (const a of args) if (a.key === null) out.push({ name: lastName(a.node.text), args: [], fromClass, guardOnly: true });
  }
  return out;
}

/** Decorators of a class declaration: its own `decorator` children, and an enclosing export's. */
function classDecorators(cls: TsNode): TsNode[] {
  const own = cls.namedChildren.filter((c) => c.type === "decorator");
  const exp = cls.parent?.type === "export_statement" ? cls.parent.namedChildren.filter((c) => c.type === "decorator") : [];
  return [...exp, ...own];
}

/**
 * A method's decorators, then its class's — only for a method of a controller
 * class (`@Controller(...)`), so an ordinary class's `@Get()`-named decorator
 * is not a route. Method decorators: typescript puts them as `decorator`
 * siblings BEFORE the method_definition in the class_body; javascript as
 * `decorator` children of the method_definition (both verified).
 */
function tsDecorations(unit: TsNode): Decoration[] {
  if (unit.type !== "method_definition") return [];
  const body = unit.parent;
  const cls = body?.type === "class_body" ? body.parent : null;
  if (!cls || (cls.type !== "class_declaration" && cls.type !== "class")) return [];
  const clsDecs = classDecorators(cls);
  const fromClass = clsDecs.flatMap((d) => tsDecoration(d, true));
  if (!fromClass.some((d) => CONTROLLER_DECORATORS.has(d.name))) return [];
  const own: TsNode[] = unit.namedChildren.filter((c) => c.type === "decorator");
  for (let s = unit.previousNamedSibling; s && (s.type === "decorator" || s.type === "comment"); s = s.previousNamedSibling) {
    if (s.type === "decorator") own.unshift(s);
  }
  return [...own.flatMap((d) => tsDecoration(d, false)), ...fromClass];
}

// Task 7: generalized into shared.ts's relativeResolver (behavior-identical —
// same join/normalize/probe logic, now parameterized by the probe-suffix
// list instead of hardcoded here).
const resolveImport = relativeResolver(["", ".ts", ".tsx", ".js", "/index.ts", "/index.js"]);

export const typescriptSupport: LanguageSupport = {
  ids: ["typescript", "tsx", "javascript"],
  functionNodeTypes: [
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
  ],
  identifierNodeTypes: ["identifier", "property_identifier"],
  assignmentSpecs: [
    { types: ["variable_declarator"], lhs: "name", rhs: "value", declares: true },
    { types: ["assignment_expression"], lhs: "left", rhs: "right" },
  ],
  destructurePatternTypes: ["object_pattern", "array_pattern"],
  bindingIdentifierTypes: ["identifier", "shorthand_property_identifier_pattern"],
  // Verified against real parse output:
  //   `const { a = user } = x`  -> object_assignment_pattern[left=binding,
  //                                right=identifier READ]
  //   `const [a = user] = x`    -> assignment_pattern[left=binding,
  //                                right=identifier READ]
  //   `const { [k]: v } = x`    -> pair_pattern[key=computed_property_name],
  //                                whose whole subtree is a READ
  // Parameter positions verified the same way (task-6 pre-flight probe):
  //   `function f(a: string = dflt)` -> required_parameter[pattern=binding,
  //                                     type=annotation, value=identifier READ]
  //   `function f(b?: T = q)`        -> optional_parameter, same fields
  //   a type_annotation subtree never binds a value name (`a: typeof x`)
  patternReadSpecs: [
    { types: ["object_assignment_pattern", "assignment_pattern"], field: "right" },
    { types: ["computed_property_name"] },
    { types: ["required_parameter", "optional_parameter"], field: "value" },
    { types: ["type_annotation"] },
  ],
  literalNodeTypes: ["string", "template_string", "number", "true", "false", "null", "undefined", "regex"],
  paramsField: "parameters",
  callSpecs: [
    // new_expression's callee field is named "constructor" in this grammar
    // version, not "function" as call_expression uses — verified against
    // actual parse output.
    { types: ["call_expression"], calleeField: "function", argsField: "arguments" },
    { types: ["new_expression"], calleeField: "constructor", argsField: "arguments" },
  ],
  importSpecs: [{ types: ["import_statement"], specifierField: "source" }],
  requireCalleeNames: ["require"],
  resolveImport,
  testFilePattern: /\.(test|spec)\.[cm]?[jt]sx?$/,
  // `expression_statement`: a `...;` statement in a pattern block is zero-or-more statements (Plan 9 Task 1).
  // `public_field_definition`: a `...;` member in a pattern class body is zero-or-more members (depth phase 3).
  // `import_specifier`: `import { ..., $N, ... } from "m"` finds one named import (depth phase 3 fix pass).
  argWrapperTypes: ["expression_statement", "public_field_definition", "import_specifier"],
  // Express: app.post('/p', ...middleware, handler). The receiver must look like
  // an app / router, so an HTTP CLIENT (axios.get('/p', cfg)) is not a route.
  routeSpecs: [{
    kind: "call", framework: "express", types: ["call_expression"],
    methodSelector: ["function", "property"], receiverSelector: ["function", "object"],
    receiver: "^(app|router|server|fastify|[A-Za-z_$]*(Router|router|App|app))$",
    argsSelector: "arguments",
    methods: { get: ["GET"], post: ["POST"], put: ["PUT"], patch: ["PATCH"], delete: ["DELETE"], all: ["ANY"] },
    middleGuards: true,
    scopeGuardMethod: "use",
  }, {
    // Depth parity (phase 5): NestJS controller methods (`@Controller('users')`
    // class, `@Post('x')` method). Only methods of a controller class
    // (tsDecorations); guards: other method / class decorators and the guard
    // classes of `@UseGuards(...)`.
    kind: "decorated", framework: "nestjs",
    routes: { Get: ["GET"], Post: ["POST"], Put: ["PUT"], Patch: ["PATCH"], Delete: ["DELETE"], All: ["ANY"] },
    pathKeys: ["path"], prefixDecorations: ["Controller", "JsonController"],
  }],
  handlerDecorations: tsDecorations,
  // `a.b`: the object is the first named child (taint.field-reads-clean, Plan 13).
  memberAccessTypes: ["member_expression"],
  commentTypes: ["comment"],
};
