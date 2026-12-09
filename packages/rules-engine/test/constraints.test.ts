import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import { RuleEngine, type Rule } from "@scanx-sec/rules-engine";

const pool = new ParserPool();
const run = async (rule: Rule, src: string, file = "a.ts") =>
  new RuleEngine(pool).runRules([rule], new Map(), file, "typescript", src, () => {});
const base = { severity: "high", languages: ["typescript"], message: "m" } as const;

describe("constraint operators", () => {
  it("pattern-not vetoes same-node matches", async () => {
    const rule: Rule = { ...base, id: "c.not", pattern: "exec($X)", "pattern-not": 'exec("safe")' };
    const fs = await run(rule, 'exec(payload); exec("safe");');
    expect(fs).toHaveLength(1);
    expect(fs[0].startLine).toBe(1);
  });
  it("matches constraint filters on the captured text", async () => {
    const rule: Rule = { ...base, id: "c.m", pattern: "setTimeout($F, ...)", constraints: [{ metavar: "F", matches: "^[\"'`]" }] };
    const fs = await run(rule, 'setTimeout("alert(1)", 5); setTimeout(() => tick(), 5);');
    expect(fs).toHaveLength(1);
  });
  it("is-not-literal drops literal captures", async () => {
    const rule: Rule = { ...base, id: "c.lit", pattern: "eval($X)", constraints: [{ metavar: "X", "is-not-literal": true }] };
    const fs = await run(rule, 'eval(userInput); eval("static string");');
    expect(fs).toHaveLength(1);
    expect(fs[0].startLine).toBe(1);
  });
  it("in-function restricts to matching enclosing functions", async () => {
    const rule: Rule = { ...base, id: "c.fn", pattern: "eval($X)", "in-function": "^handle" };
    const fs = await run(rule, "function handleReq() { eval(a); }\nfunction helper() { eval(b); }\n");
    expect(fs).toHaveLength(1);
    expect(fs[0].startLine).toBe(1);
  });
  it("taint sink pattern-not vetoes and rule-level in-function gates the sink", async () => {
    const rule: Rule = {
      ...base, id: "c.taint", "in-function": "^handle",
      taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "send($DATA)", "pattern-not": 'send("ok")' }] },
    };
    const src = [
      "function handleA(req) { send(req.query.a); }",   // fires
      'function handleB(req) { send("ok"); }',           // pattern-not (and untainted anyway)
      "function other(req) { send(req.query.b); }",      // in-function gate
    ].join("\n");
    const fs = await run(rule, src);
    expect(fs).toHaveLength(1);
    expect(fs[0].startLine).toBe(1);
  });

  it("does not inline grammar node-type literals in filters.ts (per-language executor invariant)", () => {
    const filtersPath = fileURLToPath(new URL("../src/filters.ts", import.meta.url));
    const src = readFileSync(filtersPath, "utf8");
    for (const t of [
      "variable_declarator", "assignment_expression", "lexical_declaration",
      "call_expression", "template_string", "function_declaration",
      "arrow_function", "identifier", "assignment", "module", "program",
      // Ruby node types (spec §9.3): mostly single words, which the snake_case
      // catch-all below cannot see, so they are listed explicitly.
      "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
      "hash", "string", "constant", "regex", "heredoc_beginning", "element_reference",
    ]) {
      for (const q of ['"', "'", "`"]) {
        expect(src, `filters.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
    // catch-all: no quoted snake_case grammar node-type literal at all, in any
    // of the three JS string quotings
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
  });
});

describe("function-context prefilter (review M5)", () => {
  it("compares a context pattern's string literal like the matcher does, whitespace aside", async () => {
    const rule: Rule = { ...base, id: "c.ws", pattern: "send($X)", "function-not-contains": ['setType("a; b")'] } as Rule;
    expect(await run(rule, 'function f(x) { setType("a;b"); send(x); }\nfunction g(x) { send(x); }\n')).toHaveLength(1);
  });
});

describe("not-shape constraint (FP tuning R2)", () => {
  const javaRule = (shapes: ("function" | "object")[]): Rule => ({
    severity: "high", languages: ["java"], message: "m", id: "c.shape",
    taint: { sources: [{ pattern: "request.getParameter($X)" }], sinks: [{ pattern: "$S.execute($DATA)" }] },
    constraints: [{ metavar: "DATA", "not-shape": shapes }],
  });
  const src = [
    "class A {",
    "  void f(HttpServletRequest request, Statement stmt, Executor ex) {",
    "    String id = request.getParameter(\"id\");",
    "    ex.execute(new Command(id));",
    "    ex.execute(() -> run(id));",
    "    ex.execute(status -> run(id));",
    "    ex.execute(this::run);",
    "    stmt.execute(\"SELECT \" + id);",
    "    stmt.execute(new String(id.getBytes()));",
    "    stmt.execute(new StringBuilder(\"SELECT \").append(id).toString());",
    "    stmt.execute(new java.lang.StringBuilder(id));",
    "  }",
    "}",
  ].join("\n");
  const lines = async (rule: Rule) =>
    (await new RuleEngine(pool).runRules([rule], new Map(), "A.java", "java", src, () => {})).map((f) => f.startLine);
  it("function and object (non-text) values are vetoed; strings, new String / StringBuilder are not", async () => {
    expect(await lines(javaRule(["function", "object"]))).toEqual([8, 9, 10, 11]);
  });
  it("each shape vetoes only itself", async () => {
    expect(await lines(javaRule(["function"]))).toEqual([4, 8, 9, 10, 11]);
    expect(await lines(javaRule(["object"]))).toEqual([5, 6, 8, 9, 10, 11]);
  });
  it("loader: not-shape takes a non-empty list of known shapes", async () => {
    const { parseRuleFile } = await import("@scanx-sec/rules-engine");
    const head = "id: t.x\nseverity: high\nlanguages: [java]\nmessage: m\npattern: \"f($X)\"\nconstraints:\n";
    const ok = parseRuleFile(head + "  - { metavar: X, not-shape: [function, object] }\n", "a.yaml");
    expect(ok.errors.filter((e) => e.level !== "warning")).toEqual([]);
    expect(ok.pack!.rules[0]!.constraints).toEqual([{ metavar: "X", "not-shape": ["function", "object"] }]);
    for (const bad of ["[lambda]", "[]", "function"])
      expect(parseRuleFile(head + `  - { metavar: X, not-shape: ${bad} }\n`, "a.yaml").errors.filter((e) => e.level !== "warning").length).toBeGreaterThan(0);
  });
});
