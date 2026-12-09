import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import {
  RuleEngine, collectFileFacts, emptyFacts, unitNames, paramBindings, functionUnits,
  type Rule,
} from "@scanx-sec/rules-engine";

const pool = new ParserPool();
const whereRule: Rule = {
  id: "t.where", severity: "critical", languages: ["typescript", "javascript"], message: "m",
  taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "({ $where: $DATA })" }] },
};
const DAO = [
  "function AllocationsDAO(db) {",
  "  this.getByUserIdAndThreshold = function (userId, threshold, cb) {",
  "    const q = { $where: `this.userId == ${userId}` };",
  "    return db.find(q, cb);",
  "  };",
  "}",
  "module.exports = { AllocationsDAO };",
].join("\n");
const ROUTE = [
  'const { AllocationsDAO } = require("../data/allocations-dao");',
  "function handler(req, res) {",
  "  const dao = new AllocationsDAO(db);",
  "  dao.getByUserIdAndThreshold(req.query.userId, 10, cb);",
  "}",
].join("\n");

describe("collectFileFacts", () => {
  it("summarizes param-to-sink flows with plain-data records", async () => {
    const tree = (await pool.parse("javascript", DAO))!;
    const eng = new RuleEngine(pool);
    const facts = await collectFileFacts(eng, [whereRule], new Map(), "data/allocations-dao.js", "javascript", tree.rootNode, () => {});
    const s = facts.summaries.find((x) => x.names.includes("getByUserIdAndThreshold"));
    expect(s).toBeDefined();
    const flow = s!.flows.find((f) => f.kind === "to-sink" && f.paramIndex === 0);
    expect(flow).toBeDefined();
    expect(flow!.sinkLine).toBe(3);
    expect(flow!.steps[0]!.note).toMatch(/^param userId/);
    expect(flow!.sinkContext).toBeTruthy();
    expect(facts.file).toBe("data/allocations-dao.js");
    expect(facts.lang).toBe("javascript");
    tree.delete(); eng.dispose();
  });

  it("records rule-source call-arg seeds and import specifiers", async () => {
    const tree = (await pool.parse("javascript", ROUTE))!;
    const eng = new RuleEngine(pool);
    const facts = await collectFileFacts(eng, [whereRule], new Map(), "routes/allocations.js", "javascript", tree.rootNode, () => {});
    const seed = facts.seeds.find((x) => x.calleeName === "getByUserIdAndThreshold");
    expect(seed).toBeDefined();
    expect(seed!.argIndex).toBe(0);
    expect(seed!.trace[0]!.note).toBe("source");
    expect(seed!.ruleId).toBe("t.where");
    expect(seed!.file).toBe("routes/allocations.js");
    expect(seed!.line).toBe(4);
    // one seed per (call, argument) even though nested units re-walk the call
    expect(facts.seeds.filter((x) => x.calleeName === "getByUserIdAndThreshold")).toHaveLength(1);
    expect(facts.importSpecifiers).toContain("../data/allocations-dao");
    tree.delete(); eng.dispose();
  });

  it("records to-call flows for parameter-rooted taint", async () => {
    const src = [
      "function outer(name) {",
      "  helper(name);",
      "}",
    ].join("\n");
    const tree = (await pool.parse("javascript", src))!;
    const eng = new RuleEngine(pool);
    const facts = await collectFileFacts(eng, [whereRule], new Map(), "a.js", "javascript", tree.rootNode, () => {});
    const s = facts.summaries.find((x) => x.names.includes("outer"));
    expect(s).toBeDefined();
    const flow = s!.flows.find((f) => f.kind === "to-call");
    expect(flow).toBeDefined();
    expect(flow!.calleeName).toBe("helper");
    expect(flow!.argIndex).toBe(0);
    expect(flow!.paramIndex).toBe(0);
    // a param-rooted flow is never a seed; seeds are rule-source rooted only
    expect(facts.seeds).toHaveLength(0);
    tree.delete(); eng.dispose();
  });

  it("returns empty facts when no taint rule applies and never retains AST nodes", async () => {
    const tree = (await pool.parse("javascript", ROUTE))!;
    const eng = new RuleEngine(pool);
    const patternOnly: Rule = {
      id: "p.only", severity: "low", languages: ["javascript"], message: "m", pattern: "eval($X)",
    };
    const facts = await collectFileFacts(eng, [patternOnly], new Map(), "routes/allocations.js", "javascript", tree.rootNode, () => {});
    expect(facts).toEqual(emptyFacts("routes/allocations.js", "javascript"));
    // plain data only: structured-clone round trip must survive
    const full = await collectFileFacts(eng, [whereRule], new Map(), "routes/allocations.js", "javascript", tree.rootNode, () => {});
    expect(structuredClone(full)).toEqual(full);
    tree.delete(); eng.dispose();
  });

  it("unitNames resolves declaration, declarator and this-assignment names", async () => {
    const tree = (await pool.parse("javascript", DAO))!;
    const units = functionUnits(tree.rootNode, "javascript");
    const all = units.flatMap((u) => unitNames(u, "javascript"));
    expect(all).toContain("AllocationsDAO");
    expect(all).toContain("getByUserIdAndThreshold");
    tree.delete();
  });

  it("paramBindings maps destructured parameter names to one index, excluding read positions", async () => {
    const tree = (await pool.parse("javascript", "function f(a, { b, c = fallback }) { return b; }"))!;
    const unit = functionUnits(tree.rootNode, "javascript").find((u) => u.type.includes("function"))!;
    const binds = paramBindings(unit, "javascript");
    expect(binds).toContainEqual({ name: "a", paramIndex: 0 });
    expect(binds).toContainEqual({ name: "b", paramIndex: 1 });
    expect(binds).toContainEqual({ name: "c", paramIndex: 1 });
    expect(binds.map((x) => x.name)).not.toContain("fallback"); // default value is a READ
    tree.delete();
  });

  // --- sink-suppression guard: a seed/to-call edge is dropped ONLY when the
  // SAME (call node, argument) is actually reported for this rule ------------
  const vetoRule: Rule = {
    id: "t.veto", severity: "high", languages: ["javascript"], message: "m",
    "in-function": "^nope$",
    taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "exec($DATA)" }] },
  };
  const twoArgRule: Rule = {
    id: "t.twoarg", severity: "high", languages: ["javascript"], message: "m",
    taint: {
      sources: [{ pattern: "req.query.$X" }, { pattern: "req.body.$Y" }],
      sinks: [{ pattern: "foo($DATA, $REST)" }],
    },
  };

  it("keeps the seed when passesRuleFilters vetoes the sink (no finding, so nothing covers the flow)", async () => {
    const src = "function handler(req) {\n  exec(req.query.x);\n}";
    const eng = new RuleEngine(pool);
    const res = await eng.analyzeFile([vetoRule], new Map(), "a.js", "javascript", src, () => {});
    expect(res.findings).toHaveLength(0); // in-function vetoed the sink
    const seed = res.facts.seeds.find((s) => s.calleeName === "exec");
    expect(seed).toBeDefined();
    expect(seed!.argIndex).toBe(0);
    eng.dispose();
  });

  it("keeps the seed for an argument the sink does not cover", async () => {
    const src = "function handler(req) {\n  foo(req.query.x, req.body.y);\n}";
    const tree = (await pool.parse("javascript", src))!;
    const eng = new RuleEngine(pool);
    const facts = await collectFileFacts(eng, [twoArgRule], new Map(), "a.js", "javascript", tree.rootNode, () => {});
    const args = facts.seeds.filter((s) => s.calleeName === "foo").map((s) => s.argIndex);
    expect(args).toContain(1); // arg 1 is not the sink's $DATA
    expect(args).not.toContain(0); // arg 0 IS reported by the intra finding
    tree.delete(); eng.dispose();
  });

  it("keeps a param-rooted to-call edge on a call whose sink hit is source-rooted", async () => {
    const src = "function outer(p) {\n  foo(req.query.x, p);\n}";
    const tree = (await pool.parse("javascript", src))!;
    const eng = new RuleEngine(pool);
    const facts = await collectFileFacts(eng, [twoArgRule], new Map(), "a.js", "javascript", tree.rootNode, () => {});
    const s = facts.summaries.find((x) => x.names.includes("outer"));
    expect(s).toBeDefined();
    const flow = s!.flows.find((f) => f.kind === "to-call" && f.calleeName === "foo");
    expect(flow).toBeDefined();
    expect(flow!.argIndex).toBe(1);
    expect(flow!.paramIndex).toBe(0);
    tree.delete(); eng.dispose();
  });

  it("still drops the seed for the argument its own rule reports as a sink", async () => {
    const cmdRule: Rule = {
      id: "t.cmd", severity: "high", languages: ["javascript"], message: "m",
      taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "exec($DATA)" }] },
    };
    const src = "function handler(req) {\n  exec(req.query.x);\n}";
    const tree = (await pool.parse("javascript", src))!;
    const eng = new RuleEngine(pool);
    const facts = await collectFileFacts(eng, [cmdRule], new Map(), "a.js", "javascript", tree.rootNode, () => {});
    expect(facts.seeds.filter((s) => s.calleeName === "exec")).toHaveLength(0);
    tree.delete(); eng.dispose();
  });

  // PINS THE BOUNDARY: `paramBindings` reads the executor's `paramsField`, and
  // in the TS/JS grammar a single-parameter arrow written WITHOUT parentheses
  // puts its parameter in a different, SINGULAR field. Such an arrow therefore
  // has no parameter roots, so it summarizes with no flows at all, and a
  // tainted argument handed to it cross-unit resolves to a summary that says
  // nothing. Documented on paramBindings as an accepted v1 FALSE NEGATIVE;
  // closing it needs a second field in the executor contract.
  it("an unparenthesized single-parameter arrow summarizes with no parameter flow (accepted FN)", async () => {
    const cmdRule: Rule = {
      id: "t.cmd", severity: "high", languages: ["javascript"], message: "m",
      taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "exec($DATA)" }] },
    };
    const src = ["const f = x => exec(x);", "function h(req) { f(req.query.cmd); }"].join("\n");
    const tree = (await pool.parse("javascript", src))!;
    const eng = new RuleEngine(pool);
    const facts = await collectFileFacts(eng, [cmdRule], new Map(), "a.js", "javascript", tree.rootNode, () => {});
    const arrow = facts.summaries.find((x) => x.names.includes("f"));
    expect(arrow).toBeDefined();          // the arrow IS named, so the index can see it
    expect(arrow!.flows).toEqual([]);     // ... and has nothing to say about its parameter
    expect(facts.summaries.some((s) => s.flows.some((fl) => fl.kind === "to-sink"))).toBe(false);
    // the caller half is recorded as usual — only the callee half is missing,
    // which is exactly why the flow cannot be linked
    expect(facts.seeds.some((s) => s.calleeName === "f" && s.argIndex === 0)).toBe(true);
    // control: the SAME arrow with its parameter parenthesized summarizes the
    // flow, so what is pinned above is the field shape and nothing else
    const paren = (await pool.parse("javascript", src.replace("x =>", "(x) =>")))!;
    const ok = await collectFileFacts(eng, [cmdRule], new Map(), "a.js", "javascript", paren.rootNode, () => {});
    expect(ok.summaries.find((x) => x.names.includes("f"))!.flows.some((fl) => fl.kind === "to-sink")).toBe(true);
    paren.delete(); tree.delete(); eng.dispose();
  });

  it("analyzeFile returns findings plus facts; runRules still returns findings only", async () => {
    const eng = new RuleEngine(pool);
    const res = await eng.analyzeFile([whereRule], new Map(), "routes/allocations.js", "javascript", ROUTE, () => {});
    expect(Array.isArray(res.findings)).toBe(true);
    expect(res.facts.file).toBe("routes/allocations.js");
    expect(res.facts.seeds.some((s) => s.calleeName === "getByUserIdAndThreshold")).toBe(true);
    const findings = await eng.runRules([whereRule], new Map(), "routes/allocations.js", "javascript", ROUTE, () => {});
    expect(findings).toEqual(res.findings);
    eng.dispose();
  });

  it("does not inline grammar node-type literals in summary.ts (per-language executor invariant)", () => {
    const p = fileURLToPath(new URL("../src/summary.ts", import.meta.url));
    const src = readFileSync(p, "utf8");
    for (const t of [
      "variable_declarator", "assignment_expression", "call_expression", "new_expression",
      "import_statement", "formal_parameters", "function_declaration", "arrow_function",
      "identifier", "property_identifier", "string", "program", "module",
      // Ruby node types (spec §9.3): mostly single words, which the snake_case
      // catch-all below cannot see, so they are listed explicitly.
      "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
      "hash", "constant", "regex", "heredoc_beginning", "element_reference",
    ]) {
      for (const q of ['"', "'", "`"]) {
        expect(src, `summary.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
    // no quoted snake_case grammar node-type literal at all
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
    // no language names or file extensions
    for (const l of ["typescript", "javascript", "python", "tsx", ".ts", ".js", ".py"])
      expect(src.toLowerCase()).not.toContain(`"${l}"`);
  });
});
