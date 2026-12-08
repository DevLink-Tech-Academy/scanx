import type { TsNode } from "../ast.js";
import type { LanguageSupport } from "./types.js";
import { relativeResolver } from "./shared.js";
import { spanWrapper } from "./span-wrapper.js";

/**
 * Ruby executor (tree-sitter-ruby 0.20.x from tree-sitter-wasms@0.1.13, ABI 14).
 *
 * EVERY NODE TYPE AND FIELD NAMED HERE WAS VERIFIED against live parses of that
 * grammar (the Ruby support design, §4),
 * and every node type is pinned by `ParserPool.hasNodeType` in
 * languages.test.ts, so a grammar upgrade that renames one fails loudly.
 *
 * Grammar facts this executor leans on (spec §4.1 / §4.2):
 *   - ONE `call` node type covers every call form — parens or not, receiver or
 *     not, `super(...)`, `Foo()` — as `call[receiver?, method, arguments?]`.
 *     There is no `method_call` / `command_call` in this build. A call without
 *     arguments has no `arguments` child, so the call spec skips it.
 *   - A receiver-less, argument-less name with no `!` / `?` suffix (`params`,
 *     `user_params`, `current_user`) is an `identifier`, NOT a call. That makes
 *     `params` a plain variable read (a source by pattern) and a bare helper
 *     call a variable (a known false negative until Phase 2's E4).
 *   - Plain and interpolated strings are both `string`, so `is-not-literal`
 *     judges `"#{x}"` literal (an accepted false negative, spec §4.2(4)). Taint
 *     is unaffected because every variable kind is a LEAF listed in
 *     `identifierNodeTypes`, which `literalContent` (taint.ts) never discards.
 *   - Heredoc bodies are DETACHED from the statement that opens them; the
 *     taint walk reaches them through E1 (`detachedOperands`, see heredocBody).
 *     `is-not-literal` still judges a heredoc literal (`heredoc_beginning` is a
 *     literal type), so heredoc SQL is a taint-rule finding, not a pattern one.
 *     KNOWN FALSE NEGATIVE: E1 follows one level only, so a heredoc opened
 *     inside another heredoc's interpolation (`#{<<~B}` within a body) is not
 *     reached.
 *   - `return x` wraps its value in `argument_list`; `raise` is a plain call;
 *     `and`/`or`/`not` share the `binary`/`unary` types with `&&`/`||`/`!`.
 *     None of these matter until call summaries (Phase 5), which stay omitted.
 *
 * Omitted on purpose (spec §6.1): `memberAccessTypes` (Ruby has no member-access
 * node: `a.b` is a `call`, and for a receiver-less call the first named child is
 * the METHOD, so `taint.field-reads-clean` would misread it; the method name is
 * kept from reading a local by `nameOnlyChildren` instead), `patternWrapper`
 * (bare patterns parse as real code does; `program` unwraps), `argWrapperTypes`
 * (arguments are flat), `metavarSigilRetry` (`$__SCANX_MV_Q__` would be a
 * global), `operatorNodeTypes` / `nodeTypeAliases`, `callSummaries` (Phase 5),
 * `unitNameSelector` (`method` / `singleton_method` have a `name` field),
 * `arity` / route fields / `receiverTypes` (Phase 2), `paramAnnotationSpec`,
 * `addressOf`, `handlerParamSources` (Rails actions take no parameters).
 *
 * RULE AUTHORS: a symbol slot cannot hold a metavariable. `:$X` lexes as ONE
 * `simple_symbol` leaf `:__SCANX_MV_X__`, which the matcher compares literally,
 * so `params[:$K]` / `send(:$M)` compile but never match. Write a symbol slot as
 * `$S` plus a constraint matching `^:name$` instead.
 */

/** The variable leaves; every one is a leaf node in this grammar. */
const VARIABLE_LEAVES = ["identifier", "instance_variable", "class_variable", "global_variable"] as const;

const HEREDOC_BEGINNING = "heredoc_beginning";
const HEREDOC_BODY = "heredoc_body";
const HEREDOC_END = "heredoc_end";
const COMMENT = "comment";

/**
 * The heredoc bodies that follow `s`'s line: its following named siblings,
 * skipping comments and, before the first body, the statements that start on
 * the row `s` ends on (`a(<<~A); b(<<~B)` — every body of a line follows the
 * LAST statement of that line), then the run of bodies.
 */
function bodiesAfter(s: TsNode): TsNode[] {
  const out: TsNode[] = [];
  const row = s.endPosition.row;
  for (let n = s.nextNamedSibling; n; n = n.nextNamedSibling) {
    if (n.type === COMMENT) continue;
    if (n.type === HEREDOC_BODY) { out.push(n); continue; }
    if (out.length === 0 && n.startPosition.row === row) continue;
    break;
  }
  return out;
}

/** The terminator an opener names: `<<~SQL`, `<<-'SQL'`, `<<"SQL"` -> `SQL`. */
function terminatorOf(beginning: string): string {
  return beginning.replace(/^<<[~-]?/, "").replace(/^(["'`])(.*)\1$/, "$2");
}

/**
 * E1: the detached body of a `heredoc_beginning` (spec §4.1, §6.2).
 *
 * Every heredoc body opened on a line follows the LAST statement of that line,
 * in the order the openers appear on it. So: climb from `n` (itself included)
 * to the nearest ancestor `s` that has bodies after its line (see bodiesAfter).
 * Found that way rather than by the type of the statement's container because
 * a statement inside an inline block (`xs.each { |i| f(<<~A) }`) has its body
 * after the OUTER statement, and the containers are many (`body_statement`,
 * `then`, `begin`, `ensure`, `do`, ...). The opening row `r` is the first
 * body's start row. `n` is the k-th `heredoc_beginning` on row `r` across the
 * run of statements before the bodies that ends on row `r` (`s` and its
 * same-line neighbours, document order), and its body is the k-th body.
 *
 * GUARD: the chosen body's `heredoc_end` must spell `n`'s terminator. A missing
 * terminator (the grammar then ends the body with an empty `heredoc_end`), an
 * absent body or a miscount resolves to null — never to a wrong body.
 */
function heredocBody(n: TsNode): TsNode | null {
  if (n.type !== HEREDOC_BEGINNING) return null;
  for (let s: TsNode | null = n; s; s = s.parent) {
    const bodies = bodiesAfter(s);
    if (bodies.length === 0) continue;
    const r = bodies[0]!.startPosition.row;
    if (n.startPosition.row !== r) return null;
    // The run of statements before the first body that ends on row r, in document order.
    const run: TsNode[] = [];
    for (let p = bodies[0]!.previousNamedSibling; p && p.endPosition.row === r; p = p.previousNamedSibling) run.unshift(p);
    let k = 0;
    let found = false;
    const visit = (d: TsNode): void => {
      if (found || d.endPosition.row < r) return;
      if (d.id === n.id) { found = true; return; }
      if (d.type === HEREDOC_BEGINNING && d.startPosition.row === r) k++;
      for (const c of d.namedChildren) visit(c);
    };
    for (const st of run) visit(st);
    const body = found ? bodies[k] : undefined;
    if (!body) return null;
    const end = body.namedChildren[body.namedChildCount - 1];
    return end?.type === HEREDOC_END && end.text.trim() === terminatorOf(n.text) && end.text.trim() !== "" ? body : null;
  }
  return null;
}

/** Ruby resolves `require_relative` against the requiring file even without `./`. */
// `.rb` first: `require_relative "x"` loads x.rb even when an extensionless `x` exists.
const relative = relativeResolver([".rb", ""]);

export const rubySupport: LanguageSupport = {
  ids: ["ruby"],
  // Blocks are units, walked with closure scope: an `each` block, a
  // `respond_to` block, a Sinatra route block. A lambda CONTAINS a `block`
  // (`lambda[parameters, body: block]`): two nested units, harmless.
  functionNodeTypes: ["method", "singleton_method", "lambda", "block", "do_block"],
  // `constant` lets `calleeName` read `URI(x)`; the variable kinds MUST be
  // listed, or `"#{@cmd}"` would count as literal string content.
  identifierNodeTypes: ["identifier", "constant", "instance_variable", "class_variable", "global_variable"],
  // `def` / `def self.` / `class` / `module` / `class << self` bodies are scope
  // GATES: no outer local is visible inside one and none of its locals leaks
  // out (a sibling method never reads another's `x`). Instance, class and global
  // variables (`@x`, `@@x`, `$x`) and constants are not locals: they cross.
  scopeGates: { types: ["method", "singleton_method", "class", "module", "singleton_class"], crosses: /^[@$A-Z]/ },
  // `declares` is absent everywhere: a block shares its enclosing locals, so an
  // assignment inside `each { ... }` to an outer name is visible afterwards
  // (gates above keep it inside the method). Accepted residual (as java /
  // kotlin): a clean `b += "x"` clears `b`.
  assignmentSpecs: [
    { types: ["assignment", "operator_assignment"], lhs: "left", rhs: "right" },
    // `for k in list`: `value` is the `in` node wrapping the iterable.
    { types: ["for"], lhs: "pattern", rhs: "value" },
    // E2: a block's parameters hold what the call's receiver holds
    // (`params[:ids].each { |id| … }`, `params.each do |k, v| … end`). Iterator-
    // agnostic on purpose, so every parameter takes the receiver (an
    // `each_with_index` index too; `File.open(p) { |f| }` binds the clean
    // receiver `File`). The target lies inside the block, so the walk binds it
    // in the block's own scope: it shadows an outer name there and does not
    // outlive the block. A receiver-less call (`loop { |x| }`) binds it clean.
    { types: ["call"], lhs: ["block", "parameters"], rhs: "receiver" },
  ],
  // Multiple assignment binds every name from the whole right-hand side (the
  // usual over-approximation).
  destructurePatternTypes: [
    "left_assignment_list", "destructured_left_assignment", "rest_assignment", "destructured_parameter",
    // `|k, v|`: the E2 target binds each parameter name, not the list's text.
    "block_parameters",
  ],
  // `A, B = ...` binds constants.
  bindingIdentifierTypes: [...VARIABLE_LEAVES, "constant"],
  // `a.b, h[:k] = ...` targets sit inside `left_assignment_list` and are reads;
  // so are parameter default values.
  patternReadSpecs: [
    { types: ["optional_parameter", "keyword_parameter"], field: "value" },
    { types: ["call", "element_reference", "scope_resolution"] },
  ],
  // `subshell` (backticks / %x{}) is deliberately NOT a literal: it runs a command.
  literalNodeTypes: [
    "string", "chained_string", "simple_symbol", "delimited_symbol", "hash_key_symbol", "integer", "float",
    "rational", "complex", "character", "true", "false", "nil", "regex", "string_array", "symbol_array",
    HEREDOC_BEGINNING,
  ],
  // E1: `x = <<~SQL` / `find_by_sql(<<~SQL)` hold only the beginning leaf; the
  // body (with its interpolations) is the statement's next sibling.
  detachedOperands: { types: [HEREDOC_BEGINNING], resolve: heredocBody },
  // The same field on all five unit types.
  paramsField: "parameters",
  callSpecs: [{ types: ["call"], calleeField: "method", argsField: "arguments" }],
  // A call's method name is a name, never a read of a local spelled the same:
  // `Foo.x("ls")`, `obj.x`, `self.x`, `obj&.x` and `x("ls")` do not read a tainted
  // `x` (a receiver-less call always calls the method). A bare `x` is an
  // `identifier`, not a call, and still reads the local.
  nameOnlyChildren: [{ types: ["call"], field: "method" }],
  // A call's trailing block (`{ |x| }` / `do |x| ... end`, the `block` field)
  // may be left out of a pattern: `Open3.$O3($DATA, ...)` matches
  // `Open3.popen3(cmd) { |i, o, e, t| ... }`, `File.open($P)` matches
  // `File.open(p) { |f| ... }`. A pattern that writes a block still needs one.
  // And an argument list written as only `(...)` matches a call that has none
  // (`Thread.new(...)` vs `Thread.new { }`, `$M.transaction(...)` vs `M.transaction do ... end`).
  omittableChildren: [{ types: ["call"], field: "block" }, { types: ["call"], field: "arguments", ifEllipsis: true }],
  commentTypes: ["comment"],
  nonValuePositions: {
    fields: [{ types: ["conditional"], field: "condition" }],
    operators: [
      // Comparisons and matches only. NOT `&&` / `||` / `and` / `or`: Ruby returns an
      // OPERAND (`params[:x] || default` is the commonest Rails idiom), so taint flows.
      { types: ["binary"], operatorField: "operator", operators: ["==", "!=", "<", ">", "<=", ">=", "<=>", "===", "=~", "!~"] },
      { types: ["unary"], operatorField: "operator", operators: ["!", "not"] },
    ],
    // `?` methods return a boolean by convention.
    booleanCalls: /\?$/,
    sizeCalls: /^(size|length|count|bytesize)$/,
    receiverField: "receiver",
  },
  // No `object` shape: `X.new(...)` is an ordinary call.
  valueShapes: { function: ["lambda", "block", "do_block"] },
  // The `spec/` and `test/` directories are already in the default test dirs.
  testFilePattern: /^(.*_spec|.*_test|test_.*)\.rb$/,
  // `require` is a call; plain `require` uses the load path and stays opaque.
  importSpecs: [],
  requireCalleeNames: ["require_relative"],
  // Rails autoloading (Zeitwerk) has no `require` at all: linking relies on the
  // linker's unique-name index.
  resolveImport: (specifier, fromFile, files) => {
    if (!specifier || specifier.startsWith("/")) return null;
    const rel = specifier.startsWith("./") || specifier.startsWith("../") ? specifier : `./${specifier}`;
    return relative(rel, fromFile, files);
  },
  // A hash-pair pattern (`httponly: false`, `:k => v`, `"k" => v`) is only legal
  // inside a hash: compiled inside `{ }` it is the `pair` itself, which matches
  // the entry in any hash literal OR keyword-argument list (keyword arguments
  // are `pair`s directly in `argument_list`). This replaces the hash-ellipsis
  // form `{ ..., k: v, ... }`, which does not parse. `(?!:)` keeps a scope
  // resolution (`Foo::Bar`) out. The rocket key may be a symbol, a string or a
  // bare word, which covers a metavariable key (`$K => $V`, tested against the
  // sentinel-substituted text).
  declarationWrappers: [spanWrapper(/^:?[\w?!]+:(?!:)\s*\S|^(?::\w+|["'][^"']+["']|\w+)\s*=>/, "{ ", " }")],
  // Ruby has `$UPPERCASE` globals (`$PROGRAM_NAME`, `$DEBUG`, ...), so a
  // ruby-only rule's `$NAME` is ambiguous: the loader's informational note.
  metavarSigilCollides: true,
};
