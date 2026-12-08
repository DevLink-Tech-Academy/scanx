import type { LanguageSupport, PatternWrapper, Decoration, ClassFact, ViewRenderSite } from "./types.js";

/** Trailing identifier segment of a (dotted) name. */
const csLastName = (text: string): string => /([A-Za-z_$][\w$]*)\s*$/.exec(text)?.[1] ?? text;

/** Attributes in a declaration's `attribute_list`s. Verified: `[HttpPost("x")]` ->
 * attribute_list(attribute(name: identifier, attribute_argument_list(attribute_argument(string_literal)))). */
function csAttributes(decl: TsNode, fromClass: boolean): Decoration[] {
  const out: Decoration[] = [];
  for (const list of decl.namedChildren) {
    if (list.type !== "attribute_list") continue;
    for (const a of list.namedChildren) {
      if (a.type !== "attribute") continue;
      const argList = a.namedChildren.find((c) => c.type === "attribute_argument_list");
      out.push({
        name: csLastName(a.childForFieldName("name")?.text ?? ""), fromClass,
        args: (argList?.namedChildren ?? []).map((x) => {
          const named = x.namedChildren.find((c) => c.type === "name_equals" || c.type === "name_colon");
          const value = x.namedChildren[x.namedChildCount - 1] ?? x;
          return { key: named ? csLastName(named.text.replace(/[=:]\s*$/, "")) : null, node: value };
        }),
      });
    }
  }
  return out;
}

/** Base-type names in a class's `base_list`, generic arguments and namespace qualifiers dropped. */
const csBaseNames = (cls: TsNode): string[] =>
  (cls.namedChildren.find((c) => c.type === "base_list")?.namedChildren ?? [])
    .map((b) => csLastName(b.text.replace(/<[\s\S]*>$/, "")));

/** Every class_declaration in the file, by name (first wins), cached per tree. */
const csClassIndex = new WeakMap<object, Map<string, TsNode>>();
function csClassesByName(n: TsNode): Map<string, TsNode> {
  const cached = csClassIndex.get(n.tree);
  if (cached) return cached;
  const byName = new Map<string, TsNode>();
  const stack: TsNode[] = [n.tree.rootNode];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (cur.type === "class_declaration") {
      const name = cur.childForFieldName("name")?.text;
      if (name && !byName.has(name)) byName.set(name, cur);
    }
    for (const c of cur.namedChildren) stack.push(c);
  }
  csClassIndex.set(n.tree, byName);
  return byName;
}

/** The class and its SAME-FILE base classes, nearest first. A base declared in
 * another file is not resolved (ledgered limit, Plan 13 review I5). */
function csClassChain(cls: TsNode): TsNode[] {
  const byName = csClassesByName(cls);
  const chain: TsNode[] = [];
  const seen = new Set<number>();
  for (let cur: TsNode | undefined = cls; cur && !seen.has(cur.id); ) {
    seen.add(cur.id);
    chain.push(cur);
    cur = csBaseNames(cur).map((b) => byName.get(b)).find((c) => c !== undefined);
  }
  return chain;
}

const csEnclosingClass = (unit: TsNode): TsNode | null => {
  let cls: TsNode | null = unit.parent;
  while (cls && cls.type !== "class_declaration") cls = cls.parent;
  return cls;
};

/**
 * ASP.NET MVC convention routing ({controller}/{action}): a public, non-static,
 * non-abstract, non-override method of a concrete, non-generic class named
 * *Controller that derives from a *Controller / *ControllerBase type and is not
 * an [ApiController] (those are attribute-routed only) (Plan 13).
 */
function csharpConventionalRoute(unit: TsNode): { path: string } | null {
  if (unit.type !== "method_declaration") return null;
  const mods = unit.namedChildren.filter((c) => c.type === "modifier").map((c) => c.text);
  if (!mods.includes("public") || mods.some((m) => m === "static" || m === "abstract" || m === "override")) return null;
  const cls = csEnclosingClass(unit);
  if (!cls) return null;
  const className = cls.childForFieldName("name")?.text ?? "";
  if (!/Controller$/.test(className) || className === "Controller") return null;
  if (cls.namedChildren.some((c) => (c.type === "modifier" && c.text === "abstract") || c.type === "type_parameter_list")) return null;
  // MVC routes only to controller types: the class must derive from a *Controller base
  // (Controller, ControllerBase, a project BaseController).
  if (!csBaseNames(cls).some((b) => /Controller(Base)?$/.test(b))) return null;
  if (csClassChain(cls).some((c) => csAttributes(c, true).some((d) => /^ApiController(Attribute)?$/.test(d.name)))) return null;
  // [ActionName("Delete")] renames the action (MVC's DeleteConfirmed idiom).
  const renamed = csAttributes(unit, false).find((d) => d.name === "ActionName")?.args.find((a) => a.key === null)?.node.text;
  const name = (renamed && /^@?"([^"]*)"$/.exec(renamed)?.[1]) || (unit.childForFieldName("name")?.text ?? "");
  return name ? { path: `/${className.replace(/Controller$/, "")}/${name}` } : null;
}

/** Every class in the file, for cross-file guard inheritance (Plan 13). */
function csharpClassTable(root: TsNode): ClassFact[] {
  return [...csClassesByName(root).values()].map((c) => ({
    name: c.childForFieldName("name")?.text ?? "",
    bases: csBaseNames(c),
    decorations: csAttributes(c, true).map((d) => d.name),
  }));
}

/** The handler class chain's base class when it is declared in another file. In a
 * C# base list only the first entry can be a class; the rest are interfaces. */
function csharpExternalBase(unit: TsNode): string | null {
  const cls = csEnclosingClass(unit);
  if (!cls) return null;
  const chain = csClassChain(cls);
  const base = csBaseNames(chain[chain.length - 1]!)[0];
  return base !== undefined && !csClassesByName(cls).has(base) ? base : null;
}

/** Controller methods that render a view: the name (first string argument) and the model follow. */
const RENDER_METHODS = new Set(["View", "PartialView"]);
/** Razor Pages handler methods: their parameters are bound from the request. */
const PAGE_HANDLER = /^On(?:Get|Post|Put|Delete|Patch)\w*$/;
/** Literal argument node types: a view name, never a model. */
const CS_LITERALS = new Set(["string_literal", "verbatim_string_literal", "raw_string_literal", "null_literal", "boolean_literal", "integer_literal", "real_literal", "character_literal"]);
const unquote = (t: string): string => t.replace(/^@?"|"$/g, "");

/**
 * Views a C# file renders (controller -> view linking): `View(...)` / `PartialView(...)`
 * in an MVC controller (view name = first string argument, else the action's name;
 * model = the other non-literal arguments), and a Razor Pages model in `X.cshtml.cs`
 * (renders `X.cshtml`; its handlers' parameters are request data; `[BindProperty]`
 * binds the request into the model).
 */
function csharpViewRenders(root: TsNode, rawFile: string): ViewRenderSite[] {
  const file = rawFile.replace(/\\/g, "/");
  const out: ViewRenderSite[] = [];
  const pathArea = /(?:^|\/)Areas\/([^/]+)\//.exec(file)?.[1] ?? null;
  const stack: TsNode[] = [root];
  while (stack.length > 0) {
    const cls = stack.pop()!;
    if (cls.type !== "class_declaration") { for (const c of cls.namedChildren) stack.push(c); continue; }
    for (const c of cls.namedChildren) stack.push(c);
    const name = cls.childForFieldName("name")?.text ?? "";
    const bases = csBaseNames(cls);
    if (/\.cshtml\.cs$/i.test(file) && bases.includes("PageModel")) {
      const body = cls.namedChildren.find((c) => c.type === "declaration_list");
      const handlers = (body?.namedChildren ?? []).filter((m) => m.type === "method_declaration" && PAGE_HANDLER.test(m.childForFieldName("name")?.text ?? ""));
      out.push({
        render: { view: file.slice(0, -3), page: true }, line: cls.startPosition.row + 1,
        handlers, bound: /\[\s*BindPropert(?:y|ies)\b/.test(cls.text),
      });
      continue;
    }
    if (!/Controller$/.test(name) || !bases.some((b) => /Controller(Base)?$/.test(b))) continue;
    if (cls.namedChildren.some((c) => c.type === "modifier" && c.text === "abstract")) continue;
    const areaAttr = csAttributes(cls, true).find((d) => d.name === "Area")?.args[0]?.node.text;
    const area = areaAttr && /^@?"/.test(areaAttr) ? unquote(areaAttr) : pathArea;
    const controller = name.replace(/Controller$/, "");
    const calls: TsNode[] = [];
    const inner: TsNode[] = [...cls.namedChildren];
    while (inner.length > 0) {
      const n = inner.pop()!;
      if (n.type === "class_declaration") continue; // a nested class is its own
      if (n.type === "invocation_expression") calls.push(n);
      for (const c of n.namedChildren) inner.push(c);
    }
    calls.sort((a, b) => a.startIndex - b.startIndex);
    for (const call of calls) {
      const fn = call.childForFieldName("function");
      if (!fn) continue;
      const callee = fn.type === "identifier" ? fn.text
        : fn.type === "member_access_expression" && fn.childForFieldName("expression")?.type === "this_expression" ? fn.childForFieldName("name")?.text ?? ""
        : "";
      if (!RENDER_METHODS.has(callee)) continue;
      const args = call.childForFieldName("arguments")?.namedChildren ?? [];
      const exprOf = (a: TsNode) => a.namedChildren[a.namedChildCount - 1] ?? a;
      const first = args[0] ? exprOf(args[0]) : null;
      let method: TsNode | null = call.parent;
      while (method && method.type !== "method_declaration") method = method.parent;
      const renamed = method ? csAttributes(method, false).find((d) => d.name === "ActionName")?.args.find((a) => a.key === null)?.node.text : undefined;
      const action = (renamed && /^@?"/.test(renamed) ? unquote(renamed) : method?.childForFieldName("name")?.text) ?? "";
      const named = first && (first.type === "string_literal" || first.type === "verbatim_string_literal");
      const view = named ? unquote(first!.text) : action;
      if (view === "") continue;
      const argIndexes = args.flatMap((a, i) => (CS_LITERALS.has(exprOf(a).type) ? [] : [i]));
      // A helper that is not an action (`private ActionResult Render(string m) => View("X", m)`) gets its
      // model from a caller the render facts do not see: a model built from its parameters counts as tainted.
      const mods = method?.namedChildren.filter((c) => c.type === "modifier").map((c) => c.text) ?? [];
      const helper = method !== null && (!mods.includes("public") || mods.includes("static"));
      const params = helper ? (method!.childForFieldName("parameters")?.namedChildren ?? []).map((p) => p.childForFieldName("name")?.text ?? "").filter((n) => n !== "") : [];
      const bound = params.length > 0 && argIndexes.some((i) => params.some((p) => new RegExp(`\\b${p}\\b`).test(exprOf(args[i]!).text)));
      out.push({ render: { view, controller, area }, line: call.startPosition.row + 1, call, argIndexes, ...(bound ? { bound } : {}) });
    }
  }
  return out.sort((a, b) => a.line - b.line);
}

function csharpDecorations(unit: TsNode): Decoration[] {
  if (unit.type !== "method_declaration") return [];
  const out = csAttributes(unit, false);
  // Class attributes, including those inherited from same-file base classes.
  const cls = csEnclosingClass(unit);
  if (cls) for (const c of csClassChain(cls)) out.push(...csAttributes(c, true));
  return out;
}
import type { TsNode } from "../ast.js";
import { spanWrapper } from "./span-wrapper.js";

/**
 * Every node type and field name below is verified against real parse output
 * from this repo's pinned tree-sitter-c-sharp grammar (probed via a scratch
 * vitest file, deleted before commit; the dumps are reproduced in
 * task-9-report.md).
 */

// --------------------------------------------------------------------------
// pattern wrapper (see PatternWrapper in ./types.ts for WHY this exists)
// --------------------------------------------------------------------------

/**
 * Standalone C# pattern text (e.g. `Process.Start($DATA)`) parses at file
 * scope as a C#9 top-level statement — `compilation_unit > global_statement >
 * expression_statement > invocation_expression` — never as the bare
 * `invocation_expression` real code produces inside a class/method (task-1
 * finding, reconfirmed here). `global_statement` is not one of pattern.ts's
 * generic WRAPPERS, so the default unwrap loop would stop there and every C#
 * pattern would compile to the wrong root and match nothing. Wrapping the
 * pattern in a minimal class+method shell (the smallest legal compilation
 * unit that puts a statement inside a real method body) fixes it at the
 * source, the same fix go.ts and php.ts apply for their own grammars.
 *
 * `_W`/`_m` (leading underscore) cannot collide with a metavariable sentinel
 * (`__SCANX_MV_*__`) or the ellipsis sentinel (`__SCANX_ELLIPSIS__`).
 *
 * Both halves are ASCII, so `PATTERN_PRELUDE.length` is the pattern's start
 * index in both JS string units and grammar offsets.
 */
const PATTERN_PRELUDE = "class _W { void _m() {\n";
/** Closes the wrapper's method body and class body. C# has no automatic
 * semicolon insertion, but every pattern this pack uses is a single
 * expression/assignment statement, and this grammar accepts an
 * unterminated final statement before `}` without producing an ERROR or
 * MISSING node (verified directly — see task-9-report.md's hasError probe;
 * the trailing newline is not load-bearing here the way it is for go.ts, but
 * kept for readability). */
const PATTERN_EPILOGUE = "\n} }\n";

/** The wrapper's method-body node type: the only node allowed to stand in
 * for a pattern whose text spans more than one statement (see `unwrap`). */
const WRAPPER_BODY_TYPE = "block";

/**
 * `comment` IS a NAMED node in this grammar (corrected finding — see the
 * Task 9 review fix round; the original claim that C# line comments are not
 * named was FALSE, disproven by direct probe). A trailing `//` comment
 * embedded in a pattern's own text can surface as an extra named sibling in
 * TWO different places depending on whether the pattern text supplies its
 * own terminating `;`:
 *   - WITH an explicit `;` in the pattern text: the comment lands as a
 *     sibling of the STATEMENT at the wrapper's `block` level (e.g.
 *     `Process.Start($DATA); // note` -> block[expression_statement,
 *     comment]) — exactly the shape go.ts's COMMENT_TYPE filtering handles,
 *     and `unwrap`'s block-fallback below now filters it out the same way.
 *   - WITHOUT a trailing `;` (this pack's own PATTERN_EPILOGUE never adds
 *     one): C# has no automatic-semicolon rule, so the grammar's error
 *     recovery folds the comment as a sibling NAMED child ONE LEVEL DEEPER,
 *     inside the statement node itself, alongside a synthetic MISSING `;`
 *     token (e.g. `Process.Start($DATA) // note` ->
 *     expression_statement[invocation_expression, comment, MISSING ;]).
 *     That statement node is then span-equal to the full declared range
 *     (comment included) and is returned by the FIRST branch below, before
 *     the block-level fallback ever runs — go.ts's fallback-only filtering
 *     cannot reach this case at all, because go's ASI means Go never grows a
 *     MISSING-semicolon statement node in the first place.
 * `wrap` below therefore strips a trailing line comment from the pattern
 * text BEFORE embedding it, which prevents both manifestations outright
 * (nothing is ever embedded for either fallback path to see). The
 * block-level COMMENT_TYPE filter is kept anyway, both as defense in depth
 * and because it is still reachable for an INTERIOR comment in a genuine
 * multi-statement pattern (`a(); // note\nb()`), which the trailing-only
 * strip below does not touch.
 */
const COMMENT_TYPE = "comment";

/**
 * Deepest named node under `from` whose span covers `start`..`end`, found by
 * descending while some named child still CONTAINS the whole span. Siblings
 * are disjoint, so at most one child ever qualifies: the descent is a single
 * path and always terminates. (Same helper as go.ts/php.ts's
 * `deepestCovering` — duplicated per-file rather than shared, matching their
 * existing precedent: it is a tiny, purely structural tree-sitter walk, not a
 * grammar fact, but each wrapper is self-contained.)
 */
function deepestCovering(from: TsNode, start: number, end: number): TsNode {
  let node = from;
  for (;;) {
    const child = node.namedChildren.find((c) => c.startIndex <= start && c.endIndex >= end);
    if (!child) return node;
    node = child;
  }
}

/**
 * QUOTE-AWARE scan for the start of a genuine trailing `//` comment in
 * already-trimmed pattern text — NOT a plain end-anchored regex (fix round
 * 2: the original `/[ \t]*\/\/[^\n]*$/` stripped from the FIRST `//`
 * anywhere in the text, comment or not, so a pattern like
 * `$WC.DownloadString("https://evil.com/x")` was silently corrupted to
 * `$WC.DownloadString("https:` before it ever reached the parser — the same
 * silent-pattern-death class as the original F1 finding, just one layer
 * earlier).
 *
 * Tracks a simple string-literal mode left to right over the WHOLE text
 * (so a multi-line verbatim string's embedded newlines don't desync the
 * state), and only ever reports a `//` found while OUTSIDE any string
 * literal AND with no further `\n` after it (i.e. on the pattern's own
 * final line — matching the original regex's end-anchoring, so a genuine
 * comment on an EARLIER line of a hypothetical multi-statement pattern is
 * left alone here, exactly as before; `unwrap`'s COMMENT_TYPE filter is what
 * handles that case). Escaping rules modelled:
 *   - plain `"..."` and interpolated `$"..."`: `\` escapes the next
 *     character; an unescaped `"` closes the literal.
 *   - verbatim `@"..."` and interpolated-verbatim `@$"..."`/`$@"..."`: `""`
 *     is an escaped quote (does not close); a single `"` closes it.
 * If the scan ends still inside an open literal (an unterminated/malformed
 * pattern), or never finds a qualifying `//`, it returns -1 (no strip) —
 * refusing to strip is always safe, since `unwrap`'s COMMENT_TYPE filter
 * still handles a semicolon-terminated trailing comment independently.
 *
 * ACCEPTED RESIDUAL, DOCUMENTED PER REVIEW: an interpolated string's
 * `{expr}` HOLE is not specially tracked — this scanner treats everything
 * between an interpolated string's opening `$"`/`@$"`/`$@"` and its next
 * unescaped `"` as string content, even the part that is syntactically a
 * hole. For the overwhelming majority of real patterns (a hole with no
 * quotes in it, e.g. `$"SELECT {id} FROM t"`) this is exactly correct. A
 * hole that itself contains a nested quoted literal (e.g.
 * `$"{f("x")} // note"`) can desync the quote-parity tracking; full
 * hole-aware parsing was judged disproportionate to this pack's needs (no
 * shipped pattern has this shape) and the desync always resolves toward the
 * SAFE side for THIS function's one job — every trace worked through either
 * still declines to strip (falls through to -1) or, in the one case it does
 * strip, only ever does so at a point genuinely outside string content by
 * the naive parity count, never in the middle of literal text. A trailing
 * comment specifically AFTER a `//`-bearing string literal whose pattern
 * text also contains a quote-bearing interpolation hole earlier is the one
 * shape this scanner is not proven to always resolve; vanishingly rare for
 * a security-rule pattern, and safe-by-construction if it ever occurs
 * (worst case: an actual trailing comment is left embedded, which
 * `unwrap`'s block-fallback COMMENT_TYPE filter still degrades gracefully
 * for the semicolon-terminated sub-case, and which for the unterminated
 * sub-case reproduces the ORIGINAL, pre-this-fix-round comment-in-pattern
 * limitation rather than a NEW corruption).
 */
function findTrailingCommentStart(text: string): number {
  type Mode = "code" | "escaped" | "doubled";
  let mode: Mode = "code";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (mode === "code") {
      if (c === "/" && text[i + 1] === "/" && !text.includes("\n", i)) return i;
      if (c === '"') { mode = "escaped"; i++; continue; }
      // @"..." / @$"..." / $@"...": verbatim-style escaping (doubled "").
      if (c === "@" && text[i + 1] === '"') { mode = "doubled"; i += 2; continue; }
      if (
        (c === "@" && text[i + 1] === "$" && text[i + 2] === '"') ||
        (c === "$" && text[i + 1] === "@" && text[i + 2] === '"')
      ) {
        mode = "doubled"; i += 3; continue;
      }
      // $"...": interpolated, backslash-style escaping (hole tracking is a
      // documented, accepted approximation — see the doc comment above).
      if (c === "$" && text[i + 1] === '"') { mode = "escaped"; i += 2; continue; }
      i++;
      continue;
    }
    if (mode === "escaped") {
      if (c === "\\") { i += 2; continue; }
      if (c === '"') { mode = "code"; i++; continue; }
      i++;
      continue;
    }
    // mode === "doubled"
    if (c === '"') {
      if (text[i + 1] === '"') { i += 2; continue; }
      mode = "code";
      i++;
      continue;
    }
    i++;
  }
  return -1;
}

/**
 * Strips one trailing line comment (and the whitespace before it) from the
 * END of already-trimmed pattern text, e.g. `Process.Start($DATA) // note`
 * -> `Process.Start($DATA)`, using the quote-aware scan above. A pattern
 * text with no qualifying trailing comment (including one this scan
 * declines to resolve — see its doc comment) is returned unchanged.
 */
function stripTrailingComment(code: string): string {
  const idx = findTrailingCommentStart(code);
  return idx === -1 ? code : code.slice(0, idx).replace(/[ \t]+$/, "");
}

const csharpPatternWrapper: PatternWrapper = {
  /**
   * TRIMS the pattern text before embedding it, and declares the TRIMMED
   * span (go.ts/php.ts's identical trap: a YAML block scalar hands
   * `compilePattern` a trailing newline; deriving the span from the raw text
   * length would point past what was actually embedded) — then additionally
   * strips a trailing line comment (see `stripTrailingComment` and the
   * COMMENT_TYPE comment above for why) and re-trims, since the declared
   * span must describe exactly what ends up embedded, never the raw text.
   */
  wrap: (patternText) => {
    const trimmed = patternText.trim();
    const code = stripTrailingComment(trimmed).trimEnd();
    return {
      source: `${PATTERN_PRELUDE}${code}${PATTERN_EPILOGUE}`,
      patternStart: PATTERN_PRELUDE.length,
      patternEnd: PATTERN_PRELUDE.length + code.length,
    };
  },

  /**
   * Descends from the wrapped root to the node that IS the pattern.
   *
   * Step 1 — the deepest node COVERING the span. For a single-expression or
   * single-statement pattern that is the deepest node whose span EQUALS it,
   * and it is returned: `Process.Start($DATA)` ->
   * compilation_unit > class_declaration > declaration_list >
   * method_declaration > block > expression_statement > invocation_expression
   * (expression_statement and invocation_expression share the span; descent
   * keeps going, so the call node wins — exactly the node type
   * `Process.Start(cmd)` has inside real C# code). This generalises the
   * statement-unwrap the non-wrapped path does with its WRAPPERS set,
   * without naming those wrappers: a span-equal parent is always descended
   * through. It equally handles an assignment-shaped sink
   * (`$CMD.CommandText = $DATA` -> assignment_expression) and an
   * element-access source (`Request.QueryString[$X]` ->
   * element_access_expression) — neither is call-shaped, and both round-trip
   * through the same span-equal descent (verified in task-9-report.md).
   *
   * Step 2 — no span-equal node. This grammar's `block` includes its braces
   * as unnamed tokens and has no intermediate statement-list node, so a
   * pattern spanning more than one statement stops descent at the wrapper's
   * own method body. Only that body may stand in, and what it stands for
   * depends on how much of it the pattern actually covers, once a trailing
   * `comment` sibling (see COMMENT_TYPE above — reachable here for a
   * pattern text that supplied its own `;`, or for an interior comment in a
   * multi-statement pattern) is filtered out of consideration:
   *   - exactly one non-comment named child in the span: the pattern IS that
   *     construct, with only a comment beside it in the wrapper. Re-descend
   *     on that child's own span so the pattern root is the construct, not
   *     the body.
   *   - several: a genuine multi-statement pattern (none in this pack's base
   *     rules, kept for forward compatibility with the same posture go.ts
   *     takes). The body block is the root; it matches a real block with
   *     exactly those statements, since the matcher compares named children
   *     only and ignores the braces (and, incidentally, would still ignore a
   *     genuinely interior comment the same way, since a real multi-statement
   *     candidate site would not carry one).
   *   - none: nothing survived (an empty pattern, or only a comment). null.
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
      const only = inSpan[0]!;
      return deepestCovering(only, only.startIndex, only.endIndex);
    }
    return inSpan.length > 1 ? node : null;
  },
};

// --------------------------------------------------------------------------
// executor
// --------------------------------------------------------------------------

export const csharpSupport: LanguageSupport = {
  // Verified: packages/parser's detectLanguage maps the ".cs" extension to
  // the LanguageId "csharp" (packages/parser/src/languages.ts); "cs" is an
  // EXTENSION in that map's key space, not itself a LanguageId, so it cannot
  // appear in `ids` (LanguageId[]) at all — the brief's `["csharp", "cs"]`
  // guess does not typecheck. "csharp" is both the scanner's language id and
  // the grammar file key (GRAMMAR_FILES.csharp in packages/parser/src/parse.ts).
  ids: ["csharp"],
  // Verified: method_declaration, constructor_declaration and
  // local_function_statement all carry a "parameters" field (parameter_list)
  // and a "body" or bare block child; lambda_expression carries "parameters"
  // (parameter_list, even for a single unparenthesized parameter) with either
  // an expression or a block body; anonymous_method_expression
  // (`delegate() { ... }`) carries "parameters" too when a parameter list is
  // written (it may be omitted entirely for a parameterless `delegate { }`,
  // which paramBindings already handles — childForFieldName returns null).
  functionNodeTypes: [
    "method_declaration", "constructor_declaration", "local_function_statement",
    "lambda_expression", "anonymous_method_expression",
  ],
  identifierNodeTypes: ["identifier"],
  assignmentSpecs: [
    // Verified: `x = 2;` -> expression_statement > assignment_expression
    // [left=identifier, right=integer_literal] — DIRECT fields, both present.
    { types: ["assignment_expression"], lhs: "left", rhs: "right" },
    // `var x = f();` -> local_declaration_statement > variable_declaration >
    // variable_declarator[identifier, equals_value_clause[= , <expr>]].
    // NEITHER child carries a field, and neither does equals_value_clause:
    // verified three ways against this pinned grammar (dumps in
    // task-9-report.md, re-confirmed in task-11-report.md):
    //   1. variable_declarator's `childForFieldName("name")` and
    //      `childForFieldName("value")` are BOTH null.
    //   2. equals_value_clause's own `childForFieldName("value")` is ALSO null.
    //   3. Enumerated via `Language.fieldNameForId` over all 25 field ids this
    //      grammar defines at all: "name" and "value" are real field names
    //      THIS GRAMMAR USES ELSEWHERE (a `parameter`'s name/type fields), but
    //      neither production assigns a field to its children AT ALL.
    // Task 9 therefore DROPPED this spec, because AssignmentSpec could only
    // address a child by field name. It is now expressible: ChildSelector
    // (types.ts, Task 11) adds positional and by-node-type addressing, so this
    // is the identical grammar fact, finally usable.
    //   - lhs `{ namedIndex: 0 }`: the declarator's first named child is the
    //     declared name — an `identifier` for `var x = ...`, a `tuple_pattern`
    //     for `var (a, b) = ...` (both verified), which is what makes
    //     destructurePatternTypes below live.
    //   - rhs `{ childType: "equals_value_clause" }`, NOT an index: a
    //     declarator with no initializer (`string x;`) has ONLY the name child,
    //     so a by-type lookup returns null and the taint walk skips the node —
    //     whereas `{ namedIndex: 1 }` would be null there too but would silently
    //     pick the wrong node for any future declarator shape that grows a
    //     second child. The `= expr` wrapper is TRANSPARENT to the taint engine:
    //     taintOf searches the whole rhs SUBTREE (firstSourceUnder /
    //     firstTaintedLeafUnder walk every position under it), so no descent
    //     into the clause is needed, and the trace hop renders the assignment
    //     node itself (`id = Request.QueryString["id"]`), never the `= ...`
    //     fragment. Both pinned by tests in languages.test.ts.
    { types: ["variable_declarator"], lhs: { namedIndex: 0 }, rhs: { childType: "equals_value_clause" }, declares: true },
  ],
  // tuple_pattern (`var (a, b) = T();`) is the LHS variable_declarator produces
  // for a tuple deconstruction (verified). LIVE since the variable_declarator
  // spec above landed: destructurePatternTypes is consulted (taint.ts's
  // bindNames/objectSourceOf) for the `lhs` of a MATCHED assignmentSpec, and
  // variable_declarator is now matched. Every name the pattern binds takes the
  // taint of the WHOLE right-hand side — the field-INsensitive over-taint
  // taint.ts documents for destructuring generally (`var (a, b) = T(tainted)`
  // taints both a and b); pinned by a test in languages.test.ts.
  destructurePatternTypes: ["tuple_pattern"],
  bindingIdentifierTypes: ["identifier"],
  // Verified: a `parameter`'s default value (`string s = DEFAULT_S`) is
  // wrapped in the SAME fieldless `equals_value_clause` as a declarator's
  // initializer (`predefined_type, identifier[name], equals_value_clause`
  // children; "name"/"type" fields DO work on `parameter` itself, unlike
  // variable_declarator). Without excluding it, bindingLeafNames (whose walk
  // is type/read-spec driven, not field driven, so it descends into
  // `equals_value_clause` regardless of the assignmentSpecs boundary above)
  // would wrongly bind DEFAULT_S as a parameter name of M at the same index
  // as `s` (paramBindings verified this directly — task-9-report.md). No
  // `field` is given: equals_value_clause's WHOLE subtree is read context,
  // which is exactly right for every position it appears in (a declarator's
  // initializer, a parameter's default, and — if this is ever passed to
  // bindingLeafNames some other way — anywhere else the grammar reuses this
  // node type, since "= <expression>" is never itself a binding).
  patternReadSpecs: [{ types: ["equals_value_clause"] }],
  // Verified against real parse output, one literal form each: "str" ->
  // string_literal, @"verbatim" -> verbatim_string_literal, 5 -> integer_literal,
  // 5.5 -> real_literal, true -> boolean_literal (true/false share one node
  // type, like php's "boolean" — no separate true/false node types), null ->
  // null_literal, 'c' -> character_literal.
  //
  // interpolated_string_expression is DELIBERATELY NOT listed (the brief's
  // CAUTION, independently confirmed): `$"SELECT {id}"` parses to
  // interpolated_string_expression[interpolated_string_text, interpolation,
  // interpolated_string_text, ...], and each `interpolation` node has the
  // embedded expression (e.g. `id`, an `identifier`) as a genuine named
  // child — verified live. Listing the whole interpolated_string_expression
  // as a literal would make the `is-not-literal` constraint treat a tainted
  // interpolation as an untainted literal, which is wrong (mirrors why
  // typescript.ts lists template_string as a literal ONLY for that same
  // constraint check, never as a block on propagation — see below). Taint
  // PROPAGATION is unaffected either way: `firstTaintedLeafUnder`/`taintOf`
  // (taint.ts) walk every LEAF in an expression's subtree looking for a
  // currently-tainted identifier, skipping only a non-identifier leaf inside
  // a listed literal (string content), and `interpolation`'s embedded
  // `identifier` is an identifierNodeTypes leaf, so it counts regardless of
  // this list. Pinned end-to-end by the sql-injection fixture's interpolated
  // flow and by languages.test.ts's live interpolation-child probe.
  literalNodeTypes: [
    "string_literal", "verbatim_string_literal", "integer_literal", "real_literal",
    "boolean_literal", "null_literal", "character_literal",
  ],
  // Verified: method_declaration, constructor_declaration,
  // local_function_statement, lambda_expression and anonymous_method_expression
  // all carry their parameter list under the field "parameters".
  paramsField: "parameters",
  // Plan 12: ASP.NET Core binds every action parameter from the request
  // (implicitly or via [FromBody]/[FromQuery]/[FromRoute]/[FromForm]/[FromHeader])
  // except framework-injected ones: services, [FromServices], cancellation tokens.
  handlerParamSources: {
    paramTypes: ["parameter"], typeSelector: "type",
    annotationTypes: ["attribute"], annotationName: "name",
    // Typed scalars cannot carry an injection payload, and model binding cannot instantiate an
    // interface other than the form-file / collection ones: any other is a DI service (final review I1).
    excludeTypes: /^(int|long|short|byte|sbyte|uint|ulong|ushort|decimal|double|float|bool|char|Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly|TimeSpan|Int32|Int64|Boolean)$|^I(?!(FormFile|FormFileCollection|FormCollection|Enumerable|List|Collection|ReadOnlyList|ReadOnlyCollection|Dictionary|ReadOnlyDictionary)$)[A-Z]\w*$|^(CancellationToken|HttpContext|HttpRequest|HttpResponse|ClaimsPrincipal|IServiceProvider|ILogger|ILoggerFactory|IConfiguration|IWebHostEnvironment|IHostEnvironment|IMapper)$|(DbContext|Context|Service|Repository|Repo|Manager|Factory|Provider|Options|Configuration|Environment|Logger|Client|Mapper)$/,
    excludeAnnotations: ["FromServices"],
    // Explicitly bound: a source even where the route model sees no handler (convention-routed MVC; final review I3).
    bindingAnnotations: ["FromQuery", "FromBody", "FromRoute", "FromForm", "FromHeader"],
  },
  callSpecs: [
    // Verified: `Process.Start(s)` -> invocation_expression[function=
    // member_access_expression, arguments=argument_list]. A receiverless call
    // (`local()`) simply has a bare `identifier` under "function" instead —
    // calleeField is unaffected either way.
    { types: ["invocation_expression"], calleeField: "function", argsField: "arguments" },
    // Verified: `new SqlCommand(s, conn)` -> object_creation_expression
    // [type=identifier "SqlCommand", arguments=argument_list]. Unlike java's
    // object_creation_expression (whose "type" field is a DIFFERENT node type,
    // type_identifier, excluded from identifierNodeTypes), C#'s "type" field
    // for a simple (non-generic) class name resolves to a plain `identifier`
    // — already covered by identifierNodeTypes above — so calleeName() (taint.ts)
    // finds "SqlCommand" for `new SqlCommand(...)` with no boundary needed.
    { types: ["object_creation_expression"], calleeField: "type", argsField: "arguments" },
  ],
  // Verified: an `argument_list` does not hold argument EXPRESSIONS directly —
  // each one is wrapped in its own `argument` node (`Process.Start(exe, args)`
  // -> invocation_expression[member_access_expression, argument_list[argument,
  // argument]]), which is also true of an `object_creation_expression`'s
  // argument list (`new SqlCommand(q, conn)`). A pattern's `...` therefore
  // parses as `argument[identifier "__SCANX_ELLIPSIS__"]` rather than as a
  // leaf of the list, which is why `...` used to mean "exactly one argument"
  // in C# and why this pack shipped a 1-arg clause beside every `..., ...`
  // one. Declaring the wrapper restores the uniform "zero or more remaining
  // arguments" meaning; see argWrapperTypes in types.ts for the exact rule
  // (only a wrapper whose SOLE named content is the sentinel counts, so an
  // ordinary `argument` is still matched structurally).
  // `a.b`: the object is the first named child (taint.field-reads-clean, Plan 13).
  memberAccessTypes: ["member_access_expression"],
  commentTypes: ["comment"],
  // A field is only legal in a class body; its children (modifier*, variable_declaration)
  // have the local declaration statement's shape (Plan 8 Task 6; see nodeTypeAliases in types.ts).
  nodeTypeAliases: { field_declaration: "local_declaration_statement" },
  routeSpecs: [
    {
      kind: "decorated", framework: "aspnet",
      routes: { HttpGet: ["GET"], HttpPost: ["POST"], HttpPut: ["PUT"], HttpDelete: ["DELETE"], HttpPatch: ["PATCH"], AcceptVerbs: ["GET"] },
      methodArgDecorations: ["AcceptVerbs"],
      pathKeys: ["template"], prefixDecorations: ["Route"],
      // MVC {controller}/{action} and a verb-less [Route]: any verb in the framework;
      // modelled as GET so write-only rules (CSRF) do not fire on every page action (Plan 13).
      conventional: { methods: ["GET"], skipDecorations: ["NonAction", "ChildActionOnly"] },
      anyVerbMethods: ["GET"],
    },
    {
      kind: "call", framework: "aspnet-minimal", types: ["invocation_expression"],
      methodSelector: ["function", "name"], receiverSelector: ["function", "expression"], argsSelector: "arguments",
      methods: { MapGet: ["GET"], MapPost: ["POST"], MapPut: ["PUT"], MapDelete: ["DELETE"], MapPatch: ["PATCH"] },
      // var api = app.MapGroup("/api").RequireAuthorization(); api.MapPost(...) joins it.
      groups: {
        members: "receiver", types: ["invocation_expression"], nameSelector: ["function", "name"],
        receiverSelector: ["function", "expression"], argsSelector: "arguments", methods: ["MapGroup"],
        ops: { RequireAuthorization: "named-guard", AllowAnonymous: "guard", RequireRateLimiting: "named-guard", RequireCors: "guard" },
      },
      chain: {
        types: ["invocation_expression"], nameSelector: ["function", "name"], argsSelector: "arguments",
        ops: { RequireAuthorization: "named-guard", AllowAnonymous: "guard", RequireRateLimiting: "named-guard", RequireCors: "guard" },
      },
    },
  ],
  handlerDecorations: csharpDecorations,
  conventionalRoute: csharpConventionalRoute,
  viewRenders: csharpViewRenders,
  classTable: csharpClassTable,
  externalBase: csharpExternalBase,
  // `expression_statement`: a `...;` statement in a pattern block is zero-or-more statements (Plan 9 Task 1).
  argWrapperTypes: ["argument", "expression_statement"],
  // C# `using` directives name NAMESPACES (`using System.Data.SqlClient;`),
  // never a relative source-file path, so there is no specifier-to-file
  // mapping to model — same posture as go/java/php's importSpecs: [].
  importSpecs: [],
  requireCalleeNames: [],
  // Same-namespace/same-project files need no import at all, so file-to-file
  // linking rides the taint linker's unique-name index instead of import
  // resolution — the same posture go.ts documents for the same reason.
  // Written out rather than via sameDirectoryResolver() (shared.ts): a
  // future csharp resolver would key off namespace/assembly references, not
  // a same-directory extension probe.
  resolveImport: () => null,
  testFilePattern: /Tests?\.cs$/,
  patternWrapper: csharpPatternWrapper,
  // `[Attr(...)]` inside the primary wrapper's method body parses as a
  // collection expression. As an attribute list on a dummy class it parses
  // as one; the root is the ATTRIBUTE (brackets excluded), so it also matches
  // inside a multi-attribute list `[HttpPost, IgnoreAntiforgeryToken]`.
  declarationWrappers: [
    spanWrapper(/^\[[\w.]+\s*(\([^]*\))?\]$/, "", "\nclass ScanxPattern {}\n", (t) => [1, t.length - 1]),
    // An auto-property (`public $T $F { get; set; }`) is only legal inside a type (Plan 12 Task 9).
    spanWrapper(/\{\s*(get|set|init)\b[^{}]*\}(\s*=[^;]*;)?$/, "class ScanxPattern {\n", "\n}\n"),
  ],
};
