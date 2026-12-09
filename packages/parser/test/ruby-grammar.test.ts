import { afterAll, describe, it, expect } from "vitest";
import type Parser from "web-tree-sitter";
import { ParserPool } from "@scanx-sec/parser";

/**
 * Pins the tree-sitter-ruby facts the Ruby executor relies on (spec §4.1 / §4.2),
 * so a grammar upgrade that changes a shape fails here first. Assertions are on
 * `.type` and field children only, never on `toString()`: web-tree-sitter 0.20.8
 * prints an aliased `("_call")` for some calls whose `.type` is `call` (§4.2(5)).
 */

type Node = Parser.SyntaxNode;

const pool = new ParserPool();
const trees: Parser.Tree[] = [];
afterAll(() => {
  for (const t of trees) t.delete();
  pool.dispose();
});

async function parse(src: string): Promise<Node> {
  const tree = await pool.parse("ruby", src);
  expect(tree, src).not.toBeNull();
  trees.push(tree!);
  expect(tree!.rootNode.hasError(), src).toBe(false);
  return tree!.rootNode;
}

/** The root's top-level statements (named children of `program`). */
function statements(root: Node): Node[] {
  expect(root.type).toBe("program");
  return root.namedChildren;
}

/** First node of `type` in pre-order. */
function find(node: Node, type: string): Node {
  const hit = findAll(node, type)[0];
  expect(hit, `no ${type} in ${node.text}`).toBeDefined();
  return hit!;
}

function findAll(node: Node, type: string): Node[] {
  const out: Node[] = [];
  const walk = (n: Node): void => {
    if (n.type === type) out.push(n);
    for (const c of n.namedChildren) walk(c);
  };
  walk(node);
  return out;
}

function field(node: Node, name: string): Node {
  const f = node.childForFieldName(name);
  expect(f, `${node.type} has no ${name} field`).not.toBeNull();
  return f!;
}

const types = (nodes: Node[]): string[] => nodes.map((n) => n.type);

describe("tree-sitter-ruby grammar facts (spec §4)", () => {
  it("one call node with receiver/method/arguments fields covers every call form", async () => {
    const [where] = statements(await parse('User.where("x #{p}")\n'));
    expect(where!.type).toBe("call");
    expect(field(where!, "receiver").type).toBe("constant");
    expect(field(where!, "method").text).toBe("where");
    expect(field(where!, "arguments").type).toBe("argument_list");
    expect(field(where!, "arguments").namedChildren[0]!.type).toBe("string");

    const [sys] = statements(await parse('system "ls", d\n'));
    expect(sys!.type).toBe("call");
    expect(sys!.childForFieldName("receiver")).toBeNull();
    expect(field(sys!, "method").text).toBe("system");
    expect(types(field(sys!, "arguments").namedChildren)).toEqual(["string", "identifier"]);

    const [bar] = statements(await parse("foo.bar baz, k: 1\n"));
    expect(bar!.type).toBe("call");
    expect(field(bar!, "receiver").type).toBe("identifier");
    expect(field(bar!, "method").text).toBe("bar");
    expect(types(field(bar!, "arguments").namedChildren)).toEqual(["identifier", "pair"]);

    const [blk] = statements(await parse("xs.each { |x| x }\n"));
    expect(blk!.type).toBe("call");
    expect(field(blk!, "block").type).toBe("block");
    const [doBlk] = statements(await parse("xs.each do |x|\n  x\nend\n"));
    expect(field(doBlk!, "block").type).toBe("do_block");

    const [noArgs] = statements(await parse("a.b\n"));
    expect(noArgs!.type).toBe("call");
    expect(field(noArgs!, "receiver").text).toBe("a");
    expect(field(noArgs!, "method").text).toBe("b");
    expect(noArgs!.childForFieldName("arguments")).toBeNull();
  });

  it("has no method_call / command_call node types, only call", async () => {
    expect(await pool.hasNodeType("ruby", "call")).toBe(true);
    expect(await pool.hasNodeType("ruby", "method_call")).toBe(false);
    expect(await pool.hasNodeType("ruby", "command_call")).toBe(false);
  });

  it("a bare receiver-less name is an identifier; a suffix or parens make it a call", async () => {
    for (const src of ["params\n", "reset_session\n", "user_params\n"]) {
      expect(statements(await parse(src))[0]!.type, src).toBe("identifier");
    }
    for (const src of ["foo!\n", "foo?\n", "foo()\n"]) {
      const [c] = statements(await parse(src));
      expect(c!.type, src).toBe("call");
      expect(field(c!, "method").type, src).toBe("identifier");
    }
    const [empty] = statements(await parse("foo()\n"));
    expect(field(empty!, "arguments").type).toBe("argument_list");
    expect(field(empty!, "arguments").namedChildCount).toBe(0);
    const [ctor] = statements(await parse("Foo()\n"));
    expect(ctor!.type).toBe("call");
    expect(field(ctor!, "method").type).toBe("constant");
  });

  it("element references, assignments and operator assignments", async () => {
    const [ref] = statements(await parse("params[:id]\n"));
    expect(ref!.type).toBe("element_reference");
    expect(field(ref!, "object").type).toBe("identifier");
    expect(types(ref!.namedChildren)).toEqual(["identifier", "simple_symbol"]);

    const [ivar] = statements(await parse("@u = f\n"));
    expect(ivar!.type).toBe("assignment");
    const left = field(ivar!, "left");
    expect(left.type).toBe("instance_variable");
    expect(left.namedChildCount).toBe(0); // a leaf
    expect(field(ivar!, "right").type).toBe("identifier");

    for (const [src, type] of [["$g = 1\n", "global_variable"], ["@@c = 2\n", "class_variable"]] as const) {
      const [a] = statements(await parse(src));
      expect(field(a!, "left").type, src).toBe(type);
      expect(field(a!, "left").namedChildCount, src).toBe(0);
    }

    const [op] = statements(await parse("a ||= x\n"));
    expect(op!.type).toBe("operator_assignment");
    expect(field(op!, "left").type).toBe("identifier");
    expect(field(op!, "operator").text).toBe("||=");
    expect(field(op!, "right").type).toBe("identifier");
  });

  it("multiple assignment and for loops", async () => {
    const [multi] = statements(await parse("m, n = a, b\n"));
    expect(multi!.type).toBe("assignment");
    expect(field(multi!, "left").type).toBe("left_assignment_list");
    expect(types(field(multi!, "left").namedChildren)).toEqual(["identifier", "identifier"]);
    expect(field(multi!, "right").type).toBe("right_assignment_list");

    const [loop] = statements(await parse("for k in xs\n  k\nend\n"));
    expect(loop!.type).toBe("for");
    expect(field(loop!, "pattern").type).toBe("identifier");
    const value = field(loop!, "value");
    expect(value.type).toBe("in");
    expect(value.namedChildren[0]!.type).toBe("identifier");
    expect(field(loop!, "body").type).toBe("do");
  });

  it("every unit type carries a parameters field; the parameter node types", async () => {
    const [m] = statements(await parse("def f(a, b = 1, *c, d:, e: 2, **f, &g)\n  a\nend\n"));
    expect(m!.type).toBe("method");
    expect(field(m!, "name").text).toBe("f");
    const params = field(m!, "parameters");
    expect(params.type).toBe("method_parameters");
    expect(types(params.namedChildren)).toEqual([
      "identifier", "optional_parameter", "splat_parameter", "keyword_parameter",
      "keyword_parameter", "hash_splat_parameter", "block_parameter",
    ]);
    const [, opt, splat, kw, kwDefault, hashSplat, blockParam] = params.namedChildren;
    expect(field(opt!, "name").text).toBe("b");
    expect(field(opt!, "value").text).toBe("1");
    expect(field(splat!, "name").text).toBe("c");
    expect(field(kw!, "name").text).toBe("d");
    expect(kw!.childForFieldName("value")).toBeNull();
    expect(field(kwDefault!, "value").text).toBe("2");
    expect(field(hashSplat!, "name").text).toBe("f");
    expect(field(blockParam!, "name").text).toBe("g");
    expect(field(m!, "body").type).toBe("body_statement");

    const [noParens] = statements(await parse("def g x, y\n  x\nend\n"));
    expect(field(noParens!, "parameters").type).toBe("method_parameters");

    const [sm] = statements(await parse("def self.m(x)\n  x\nend\n"));
    expect(sm!.type).toBe("singleton_method");
    expect(field(sm!, "object").type).toBe("self");
    expect(field(sm!, "parameters").type).toBe("method_parameters");

    const block = field(statements(await parse("xs.map { |x| x }\n"))[0]!, "block");
    expect(block.type).toBe("block");
    expect(field(block, "parameters").type).toBe("block_parameters");
    expect(field(block, "body").type).toBe("block_body");

    const doBlock = field(statements(await parse("xs.each do |a, (b, c)|\n  a\nend\n"))[0]!, "block");
    expect(doBlock.type).toBe("do_block");
    const bp = field(doBlock, "parameters");
    expect(bp.type).toBe("block_parameters");
    expect(types(bp.namedChildren)).toEqual(["identifier", "destructured_parameter"]);
    expect(field(doBlock, "body").type).toBe("body_statement");

    const [lam] = statements(await parse("->(y) { y }\n"));
    expect(lam!.type).toBe("lambda");
    expect(field(lam!, "parameters").type).toBe("lambda_parameters");
    const lamBody = field(lam!, "body");
    expect(lamBody.type).toBe("block"); // a lambda contains a block
    expect(field(lamBody, "body").type).toBe("block_body");
  });

  it("heredoc bodies are detached: the next sibling statement holds the body", async () => {
    const assign = statements(await parse("q = <<~SQL\n  select #{x}\nSQL\nputs q\n"));
    expect(assign[0]!.type).toBe("assignment");
    const right = field(assign[0]!, "right");
    expect(right.type).toBe("heredoc_beginning");
    expect(right.namedChildCount).toBe(0); // a leaf
    expect(assign[0]!.nextNamedSibling!.type).toBe("heredoc_body");
    expect(types(assign[1]!.namedChildren)).toEqual(["heredoc_content", "interpolation", "heredoc_content", "heredoc_end"]);
    expect(assign[2]!.type).toBe("call");

    const arg = statements(await parse("User.find_by_sql(<<~SQL)\n  select #{x}\nSQL\n"));
    expect(arg[0]!.type).toBe("call");
    expect(types(field(arg[0]!, "arguments").namedChildren)).toEqual(["heredoc_beginning"]);
    expect(arg[1]!.type).toBe("heredoc_body");
    expect(find(arg[1]!, "interpolation").namedChildren[0]!.type).toBe("identifier");

    const two = statements(await parse("f(<<~A, <<~B)\n  a\nA\n  b\nB\n"));
    expect(types(field(two[0]!, "arguments").namedChildren)).toEqual(["heredoc_beginning", "heredoc_beginning"]);
    expect(types(two.slice(1))).toEqual(["heredoc_body", "heredoc_body"]);
    expect(find(two[1]!, "heredoc_end").text).toBe("A");
    expect(find(two[2]!, "heredoc_end").text).toBe("B");
  });

  it("return wraps its value in an argument_list with no field; raise is a plain call", async () => {
    const [m] = statements(await parse("def f\n  return x\nend\n"));
    const ret = find(m!, "return");
    expect(types(ret.namedChildren)).toEqual(["argument_list"]);
    expect(ret.namedChildren[0]!.namedChildren[0]!.type).toBe("identifier");
    expect(ret.childForFieldName("value")).toBeNull();

    const [raise] = statements(await parse("raise E\n"));
    expect(raise!.type).toBe("call");
    expect(field(raise!, "method").text).toBe("raise");
  });

  it("visibility: bare private is an identifier statement; private def is a call wrapping the method", async () => {
    const [cls] = statements(await parse("class C\n  private\n  def a; end\nend\n"));
    expect(cls!.type).toBe("class");
    const body = field(cls!, "body");
    expect(body.type).toBe("body_statement");
    expect(types(body.namedChildren)).toEqual(["identifier", "method"]);
    expect(body.namedChildren[0]!.text).toBe("private");

    const [cls2] = statements(await parse("class C\n  private def x; end\nend\n"));
    const call = field(cls2!, "body").namedChildren[0]!;
    expect(call.type).toBe("call");
    expect(field(call, "method").text).toBe("private");
    const args = field(call, "arguments");
    expect(args.type).toBe("argument_list");
    expect(types(args.namedChildren)).toEqual(["method"]);
  });

  it("keyword arguments are pairs directly in argument_list; backticks and %x are subshells", async () => {
    const [kw] = statements(await parse("f(k: 1)\n"));
    const pair = field(kw!, "arguments").namedChildren[0]!;
    expect(pair.type).toBe("pair");
    expect(field(pair, "key").type).toBe("hash_key_symbol");
    expect(field(pair, "value").type).toBe("integer");

    for (const src of ["`ls #{d}`\n", "%x{ls #{d}}\n"]) {
      const [sub] = statements(await parse(src));
      expect(sub!.type, src).toBe("subshell");
      expect(types(sub!.namedChildren), src).toContain("interpolation");
    }
  });

  it("plain and interpolated strings are both string; comments are named", async () => {
    const [interp] = statements(await parse('"a #{x}"\n'));
    expect(interp!.type).toBe("string");
    expect(types(interp!.namedChildren)).toEqual(["string_content", "interpolation"]);
    const [plain] = statements(await parse("'a'\n"));
    expect(plain!.type).toBe("string");

    const root = await parse("# note\nfoo(1) # trailing\n");
    expect(types(statements(root))).toEqual(["comment", "call", "comment"]);
    expect(root.namedChildren[0]!.isNamed()).toBe(true);
  });

  it("hasNodeType is false for languages without a grammar and for unknown types, and never throws", async () => {
    expect(await pool.hasNodeType("ruby", "heredoc_body")).toBe(true);
    expect(await pool.hasNodeType("ruby", "no_such_node_type")).toBe(false);
    expect(await pool.hasNodeType("dockerfile", "call")).toBe(false);
    expect(await pool.hasNodeType("razor", "call")).toBe(false);
    expect(await pool.hasNodeType("python", "call")).toBe(true);
  });

  it("hasNodeType is false for an empty or falsy type (it would match a hidden symbol)", async () => {
    expect(await pool.hasNodeType("ruby", "")).toBe(false);
    expect(await pool.hasNodeType("ruby", undefined as unknown as string)).toBe(false);
    expect(await pool.hasNodeType("python", "")).toBe(false);
  });

  it("hasNodeType reports hidden supertypes (documented)", async () => {
    expect(await pool.hasNodeType("ruby", "_expression")).toBe(true);
  });

  it("hasNodeType never throws when a grammar fails to load", async () => {
    const Language = (await import("web-tree-sitter")).default.Language;
    const load = Language.load;
    Language.load = async () => { throw new Error("grammar load failed"); };
    try {
      const failing = new ParserPool();
      await expect(failing.hasNodeType("go", "call_expression")).resolves.toBe(false);
      failing.dispose();
    } finally {
      Language.load = load;
    }
  });
});
