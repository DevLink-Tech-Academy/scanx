import type { LanguageId } from "@scanx-sec/parser";
import { functionUnits, nestedScopeOf, selectPath, walk, type TsNode } from "./ast.js";
import { getLanguageSupport } from "./languages/index.js";
import type { CallRouteSpec, Decoration, DecoratedRouteSpec, LanguageSupport, RouteGroupSpec } from "./languages/types.js";

/**
 * The route / handler model (Plan 9 Task 2). ENGINE-GENERIC: every framework
 * shape — which calls register routes, which decorations declare them, how a
 * grammar spells a decorator — comes from the language executor
 * (`LanguageSupport.routeSpecs` / `handlerDecorations`); nothing here names a
 * node type, framework API or language.
 */

/** One HTTP route found in a file. In-process only: it holds CST nodes. */
export interface RouteFact {
  framework: string;
  /** Upper-case HTTP methods; `["ANY"]` when the route accepts every method. */
  methods: string[];
  /** The route path as written (a class prefix joined in), or null when not in this file (Django). */
  path: string | null;
  /** Guard names, sorted and de-duplicated: middleware, wrappers, non-route decorations. */
  guards: string[];
  /** The registration call or the decorated handler — where a finding is reported. */
  node: TsNode;
  /** The handler function node when it is in this file (inline or declared here), else null. */
  handler: TsNode | null;
  /** The handler class's base type declared in ANOTHER file, whose class-level guards
   * are inherited but only resolvable across files (`LanguageSupport.externalBase`). */
  externalBase?: string;
}

/** A string literal's contents, or null for anything else. Delimiters only, no escapes. */
function stringValue(n: TsNode): string | null {
  const m = /^[@rRbBuUfF$]*(["'`])([\s\S]*)\1$/.exec(n.text);
  return m ? m[2]! : null;
}

/** The trailing identifier segment of a dotted / scoped name (`app.route` -> `route`). */
function lastSegment(text: string): string {
  const m = /([A-Za-z_$][\w$]*)\s*$/.exec(text.replace(/\([\s\S]*$/, ""));
  return m ? m[1]! : text;
}

/** A guard's display name: a string's contents, a call's callee text, or the expression text. */
function guardName(n: TsNode): string {
  const s = stringValue(n);
  if (s !== null) return s;
  const i = n.text.indexOf("(");
  return (i >= 0 ? n.text.slice(0, i) : n.text).trim();
}

/**
 * An argument's IDENTITY as a guard ("arg-guard"): a string's contents, else the
 * last identifier before any call parentheses, with a trailing class-literal
 * suffix dropped — `new Ns\AuthMiddleware()` -> AuthMiddleware, `$authMw` -> authMw,
 * `JwtAuthentication::class` -> JwtAuthentication. Registration helpers like a
 * generic `add(...)` then carry what they install, not their own name.
 */
function argIdentity(n: TsNode): string {
  const s = stringValue(n);
  if (s !== null) return s;
  const i = n.text.indexOf("(");
  const head = (i >= 0 ? n.text.slice(0, i) : n.text).trim().replace(/(::|\.)class$/, "");
  const m = /([A-Za-z_]\w*)$/.exec(head);
  return m ? m[1]! : head;
}

/** HTTP method names out of a value node: a list, a string, or a `RequestMethod.POST`-style reference. */
function methodValues(n: TsNode): string[] {
  const items = stringValue(n) === null && n.namedChildCount > 0 && !/^[\w$.]+$/.test(n.text) ? n.namedChildren : [n];
  const out: string[] = [];
  for (const it of items) {
    const v = stringValue(it) ?? lastSegment(it.text);
    if (/^[A-Za-z]+$/.test(v)) out.push(v.toUpperCase());
  }
  return out;
}

/** An argument node with the executor's per-argument wrapper removed. */
function unwrapArg(n: TsNode, support: LanguageSupport): TsNode {
  if (support.argWrapperTypes?.includes(n.type) && n.namedChildCount === 1) return n.namedChildren[0]!;
  return n;
}

function joinPath(prefix: string | null, path: string | null): string | null {
  if (prefix === null) return path;
  if (path === null) return prefix;
  return `${prefix.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}

const finish = (guards: string[]): string[] => [...new Set(guards.filter((g) => g !== ""))].sort();

/** The function unit a handler EXPRESSION stands for: an inline function, or a same-file function of that name. */
function resolveHandler(expr: TsNode, units: TsNode[], unitTypes: Set<string>): TsNode | null {
  if (unitTypes.has(expr.type)) return expr;
  let inline: TsNode | null = null;
  walk(expr, (n) => { if (!inline && unitTypes.has(n.type)) inline = n; });
  if (inline) return inline;
  const name = lastSegment(expr.text);
  for (const u of units) {
    const nameNode = u.childForFieldName("name");
    if (nameNode && nameNode.text === name) return u;
  }
  return null;
}

/** Every string literal in `n` (itself, or the elements of a list). */
function strings(n: TsNode): string[] {
  const own = stringValue(n);
  if (own !== null) return [own];
  const out: string[] = [];
  for (const c of n.namedChildren) out.push(...strings(c));
  return out;
}

interface GroupInfo { prefix: string | null; guards: string[] }
interface Groups {
  /** receiver groups: variable text -> the group's (composed) prefix and guards */
  byReceiver: Map<string, GroupInfo>;
  /** closure groups: registrations starting inside [start, end) join them */
  byRange: (GroupInfo & { start: number; end: number })[];
}

/**
 * The calls chained around a group call, in source order: the receivers it is
 * called ON (`X::a(..)->b(..)->group(..)`: a call whose FIRST
 * named child is a group-typed call) and the calls made on its result
 * (`group(..).guard()`), with the outermost node last.
 */
function groupChain(n: TsNode, g: RouteGroupSpec, types: Set<string>): TsNode[] {
  const below: TsNode[] = [];
  for (let cur = n.namedChildren[0]; cur && types.has(cur.type); cur = cur.namedChildren[0]) below.unshift(cur);
  const above: TsNode[] = [];
  let cur = n;
  for (;;) {
    let up = cur.parent;
    if (up && !types.has(up.type)) up = up.parent;
    if (!up || !types.has(up.type)) break;
    const upArgs = selectPath(up, g.argsSelector);
    if (upArgs && cur.startIndex >= upArgs.startIndex && cur.endIndex <= upArgs.endIndex) break;
    above.push(up);
    cur = up;
  }
  return [...below, n, ...above];
}

/** The variable a node's value is assigned to (the executor's assignment shapes), or null. */
function assignedTo(n: TsNode, support: LanguageSupport): string | null {
  let cur: TsNode | null = n;
  for (let depth = 0; cur && depth < 4; depth++, cur = cur.parent) {
    for (const a of support.assignmentSpecs) {
      if (!a.types.includes(cur.type)) continue;
      const lhs = selectPath(cur, a.lhs), rhs = selectPath(cur, a.rhs);
      // A nested-scope target (a block parameter) is not a variable the value is stored in.
      if (lhs && Array.isArray(a.lhs) && nestedScopeOf(cur, lhs, new Set(support.functionNodeTypes))) continue;
      if (lhs && rhs && n.startIndex >= rhs.startIndex && n.endIndex <= rhs.endIndex) return lhs.text;
    }
  }
  return null;
}

function collectGroups(
  root: TsNode, g: RouteGroupSpec, support: LanguageSupport, unitTypes: Set<string>,
  scopeGuards: (receiver: string | null, before: number, path: string | null) => string[],
): Groups {
  const types = new Set(g.types);
  const groups: Groups = { byReceiver: new Map(), byRange: [] };
  walk(root, (n) => {
    if (!types.has(n.type) || !g.methods.includes(selectPath(n, g.nameSelector)?.text ?? "")) return;
    let prefix: string | null = null;
    const guards: string[] = [];
    let closure: TsNode | null = null;
    for (const c of groupChain(n, g, types)) {
      const name = selectPath(c, g.nameSelector)?.text ?? "";
      const args = (selectPath(c, g.argsSelector)?.namedChildren ?? []).map((a) => unwrapArg(a, support));
      if (c === n) {
        args.forEach((arg, i) => {
          if (unitTypes.has(arg.type)) { closure = arg; return; }
          const s = stringValue(arg);
          if (s !== null) { if (i === 0) prefix = joinPath(prefix, s); return; }
          let keyed = false;
          walk(arg, (p) => {
            if (p.namedChildCount !== 2) return;
            const key = stringValue(p.namedChildren[0]!);
            if (key === null) return;
            if ((g.guardKeys ?? []).includes(key)) { guards.push(...strings(p.namedChildren[1]!)); keyed = true; }
            if ((g.prefixKeys ?? []).includes(key)) { prefix = joinPath(prefix, strings(p.namedChildren[1]!)[0] ?? null); keyed = true; }
          });
          if (!keyed && g.members === "receiver") guards.push(guardName(arg));
        });
        continue;
      }
      const op = g.ops?.[name];
      const vals = args.flatMap(strings);
      // "guard": its string args name the guard (`->middleware('auth')`), else its own name.
      // "named-guard": its own name IS the guard, args are policy names (`.RequireRateLimiting("login")`).
      if (op === "guard") guards.push(...(vals.length > 0 ? vals : [name]));
      else if (op === "named-guard") guards.push(name, ...vals);
      else if (op === "arg-guard") guards.push(...args.map(argIdentity));
      else if (op === "prefix") prefix = joinPath(prefix, vals[0] ?? null);
    }
    if (g.members === "closure") {
      if (closure) groups.byRange.push({ start: (closure as TsNode).startIndex, end: (closure as TsNode).endIndex, prefix, guards });
      return;
    }
    const chain = groupChain(n, g, types);
    const variable = assignedTo(chain[chain.length - 1]!, support);
    if (variable === null) return;
    const recv = g.receiverSelector ? (selectPath(n, g.receiverSelector)?.text ?? null) : null;
    const parent = recv !== null ? groups.byReceiver.get(recv) : undefined;
    groups.byReceiver.set(variable, {
      prefix: joinPath(parent?.prefix ?? null, prefix),
      guards: [...(parent?.guards ?? []), ...scopeGuards(recv, n.startIndex, prefix), ...guards],
    });
  });
  return groups;
}

function callRoutes(root: TsNode, spec: CallRouteSpec, support: LanguageSupport, units: TsNode[], unitTypes: Set<string>): RouteFact[] {
  const types = new Set(spec.types);
  const receiverRe = spec.receiver !== undefined ? new RegExp(spec.receiver) : null;
  const receiverText = (call: TsNode): string | null =>
    spec.receiverSelector ? (selectPath(call, spec.receiverSelector)?.text ?? null) : null;
  // Scope middleware (app.use([path,] ...mw)) per receiver, in document order.
  const scopes: { receiver: string | null; start: number; prefix: string | null; guards: string[] }[] = [];
  const mounts = new Map<string, GroupInfo>();
  const routeReceivers = new Set<string>();
  if (spec.scopeGuardMethod !== undefined && spec.receiverSelector) {
    walk(root, (call) => {
      if (!types.has(call.type)) return;
      const m = selectPath(call, spec.methodSelector);
      if (m && spec.methods[m.text]) { const r = receiverText(call); if (r !== null) routeReceivers.add(r); }
    });
  }
  if (spec.scopeGuardMethod !== undefined) {
    walk(root, (call) => {
      if (!types.has(call.type) || selectPath(call, spec.methodSelector)?.text !== spec.scopeGuardMethod) return;
      const recv = receiverText(call);
      if (receiverRe && (recv === null || !receiverRe.test(recv))) return;
      const args = (selectPath(call, spec.argsSelector)?.namedChildren ?? []).map((a) => unwrapArg(a, support));
      const prefix = args.length > 0 ? stringValue(args[0]!) : null;
      const scopeName = spec.scopeGuardIdentity ? argIdentity : guardName;
      let mws = prefix !== null ? args.slice(1) : args;
      // use('/admin', requireLogin, adminRouter): the last argument is a
      // router registered in this file — mounted under the prefix with the
      // other arguments as its guards, and not itself a guard.
      const last = mws[mws.length - 1];
      if (last && routeReceivers.has(last.text)) {
        mounts.set(last.text, { prefix, guards: mws.slice(0, -1).map(scopeName) });
        mws = mws.slice(0, -1);
      }
      if (mws.length > 0) scopes.push({ receiver: recv, start: call.startIndex, prefix, guards: mws.map(scopeName) });
    });
  }
  const scopeGuards = (receiver: string | null, before: number, path: string | null): string[] =>
    scopes.filter((sc) => sc.start < before && sc.receiver === receiver && (sc.prefix === null || (path ?? "").startsWith(sc.prefix)))
      .flatMap((sc) => sc.guards);
  const groups: Groups = spec.groups
    ? collectGroups(root, spec.groups, support, unitTypes, scopeGuards)
    : { byReceiver: new Map(), byRange: [] };
  const out: RouteFact[] = [];
  walk(root, (call) => {
    if (!types.has(call.type)) return;
    const methodNode = selectPath(call, spec.methodSelector);
    if (!methodNode) return;
    const methods = spec.methods[methodNode.text];
    if (!methods) return;
    if (receiverRe) {
      const recv = spec.receiverSelector ? selectPath(call, spec.receiverSelector) : null;
      if (!recv || !receiverRe.test(recv.text)) return;
    }
    const argsNode = selectPath(call, spec.argsSelector);
    if (!argsNode) return;
    const args = argsNode.namedChildren.map((a) => unwrapArg(a, support));
    const pathIdx = spec.pathArg ?? 0;
    if (args.length < Math.max(spec.minArgs ?? 2, pathIdx + 2)) return;
    let path = stringValue(args[pathIdx]!);
    if (path === null) return;
    let methodsHere = methods;
    const prefixed = spec.pathMethodPrefix ? /^([A-Z]+)\s+(\S[\s\S]*)$/.exec(path) : null;
    if (prefixed) { methodsHere = [prefixed[1]!]; path = prefixed[2]!; }
    const guards: string[] = [];
    const recvText = receiverText(call);
    guards.push(...scopeGuards(recvText, call.startIndex, path));
    const joined = recvText !== null ? (groups.byReceiver.get(recvText) ?? mounts.get(recvText)) : undefined;
    const enclosing = groups.byRange.filter((gr) => call.startIndex >= gr.start && call.endIndex <= gr.end);
    for (const gr of [...enclosing].reverse()) { path = joinPath(gr.prefix, path); guards.push(...gr.guards); }
    if (joined) { path = joinPath(joined.prefix, path); guards.push(...joined.guards); }
    if (spec.middleGuards) for (const a of args.slice(pathIdx + 1, -1)) guards.push(guardName(a));
    let handlerExpr = args[args.length - 1]!;
    if (spec.wrapperGuards) {
      // auth(logged(handler)) -> guards auth, logged; the innermost argument is the handler.
      for (;;) {
        const inner = handlerExpr.namedChildren.find((c) => c.type === argsNode.type);
        if (!inner || inner.namedChildCount !== 1) break;
        const name = guardName(handlerExpr);
        if (!(spec.ignoreWrappers ?? []).includes(name)) guards.push(name);
        handlerExpr = unwrapArg(inner.namedChildren[0]!, support);
      }
    }
    let routeMethods = methodsHere;
    let node: TsNode = call;
    if (spec.chain) {
      const chainTypes = new Set(spec.chain.types);
      let cur: TsNode = call;
      for (;;) {
        let up = cur.parent;
        if (up && !chainTypes.has(up.type)) up = up.parent; // one member-access node in between
        if (!up || !chainTypes.has(up.type)) break;
        const upArgs = selectPath(up, spec.chain.argsSelector);
        if (upArgs && cur.startIndex >= upArgs.startIndex && cur.endIndex <= upArgs.endIndex) break; // cur is an ARGUMENT, not the receiver
        const nameNode = selectPath(up, spec.chain.nameSelector);
        const op = nameNode ? spec.chain.ops[nameNode.text] : undefined;
        if (op && nameNode) {
          const vals = (upArgs?.namedChildren ?? []).map((a) => unwrapArg(a, support));
          if (op === "methods") {
            const ms = vals.flatMap(methodValues);
            if (ms.length > 0) routeMethods = ms;
          } else if (op === "arg-guard") {
            guards.push(...vals.map(argIdentity));
          } else {
            const names = vals.map((v) => stringValue(v)).filter((v): v is string => v !== null);
            guards.push(...(op === "named-guard" ? [nameNode.text, ...names] : names.length > 0 ? names : [nameNode.text]));
          }
        }
        node = up;
        cur = up;
      }
    }
    out.push({
      framework: spec.framework, methods: [...routeMethods], path: path!, guards: finish(guards), node,
      handler: resolveHandler(handlerExpr, units, unitTypes),
    });
  });
  return out;
}

function decoratedRoutes(spec: DecoratedRouteSpec, support: LanguageSupport, units: TsNode[]): RouteFact[] {
  const read = support.handlerDecorations;
  if (!read) return [];
  const out: RouteFact[] = [];
  const withBase = (r: RouteFact, unit: TsNode): RouteFact => {
    const base = support.externalBase?.(unit) ?? null;
    return base === null ? r : { ...r, externalBase: base };
  };
  for (const unit of units) {
    const decs: Decoration[] = read(unit);
    const isPrefix = (d: Decoration): boolean => (spec.prefixDecorations ?? []).includes(d.name);
    const route = decs.find((d) => !d.fromClass && !d.guardOnly && spec.routes[d.name] !== undefined);
    // A prefix decoration on the method itself (ASP.NET [Route("x")]) is its path;
    // alone, it routes the method for any verb (Plan 13).
    const methodPrefix = decs.find((d) => !d.fromClass && isPrefix(d));
    const classPrefix = decs.find((d) => d.fromClass && isPrefix(d));
    const conv = spec.conventional ? support.conventionalRoute?.(unit) ?? null : null;
    if (!route && !(methodPrefix && spec.anyVerbMethods)) {
      // Convention routing: an action by naming convention, with no route decoration.
      if (conv && !decs.some((d) => !d.fromClass && (spec.conventional!.skipDecorations ?? []).includes(d.name))) {
        const guards = decs.filter((d) => !(d.fromClass && isPrefix(d))).map((d) => d.name);
        out.push(withBase({ framework: spec.framework, methods: [...spec.conventional!.methods], path: conv.path, guards: finish(guards), node: unit, handler: unit }, unit));
      }
      continue;
    }
    const pathOf = (d: Decoration): string | null => {
      const keyed = d.args.find((a) => a.key !== null && (spec.pathKeys ?? []).includes(a.key));
      if (keyed) return stringValue(keyed.node);
      const pos = d.args.find((a) => a.key === null && stringValue(a.node) !== null);
      return pos ? stringValue(pos.node) : null;
    };
    let methods = route ? spec.routes[route.name]! : spec.anyVerbMethods!;
    const verbsOnly = route !== undefined && (spec.methodArgDecorations ?? []).includes(route.name);
    if (route && verbsOnly) {
      // Every positional argument is a method (ASP.NET [AcceptVerbs("POST")], [AcceptVerbs(HttpVerbs.Get | HttpVerbs.Post)]).
      const ms = route.args.filter((a) => a.key === null).flatMap((a) => methodValues(a.node));
      if (ms.length > 0) methods = ms;
    } else if (route) {
      const methodsArg = route.args.find((a) => a.key !== null && (spec.methodsKeys ?? []).includes(a.key));
      const firstPositional = route.args.find((a) => a.key === null);
      if (methodsArg) methods = methodValues(methodsArg.node);
      else if (firstPositional && stringValue(firstPositional.node) === null && firstPositional.node.namedChildCount > 0) {
        const ms = methodValues(firstPositional.node);
        if (ms.length > 0) methods = ms;
      }
    }
    const own = (route && !verbsOnly ? pathOf(route) : null) ?? (methodPrefix ? pathOf(methodPrefix) : null);
    const prefix = classPrefix ? pathOf(classPrefix) : null;
    // No template anywhere: a convention-routed action keeps its {controller}/{action} path.
    const path = own === null && prefix === null ? conv?.path ?? null : joinPath(prefix, own);
    const guards = decs.filter((d) => d !== route && d !== methodPrefix && d !== classPrefix).map((d) => d.name);
    out.push(withBase({ framework: spec.framework, methods: [...methods], path, guards: finish(guards), node: unit, handler: unit }, unit));
  }
  return out;
}

/** Every route the executor's specs recognise in one parsed file, in document order. */
export function routeFacts(root: TsNode, lang: LanguageId): RouteFact[] {
  const support = getLanguageSupport(lang);
  if (!support?.routeSpecs?.length) return [];
  const units = functionUnits(root, lang).filter((u) => u !== root);
  const unitTypes = new Set(support.functionNodeTypes);
  const out: RouteFact[] = [];
  for (const spec of support.routeSpecs) {
    out.push(...(spec.kind === "call" ? callRoutes(root, spec, support, units, unitTypes) : decoratedRoutes(spec, support, units)));
  }
  return out.sort((a, b) => a.node.startIndex - b.node.startIndex);
}
