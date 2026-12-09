import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import {
  RuleEngine, compileTaint, propagateUnit, functionUnits, collectFileFacts, linkAcrossFiles, getLanguageSupport,
  type Rule, type FileFacts,
} from "@scanx-sec/rules-engine";

const pool = new ParserPool();
const cmdInjection: Rule = {
  id: "js.cmd-injection", severity: "critical", languages: ["typescript", "javascript"],
  message: "user input reaches exec", cwe: "CWE-78",
  taint: {
    sources: [{ pattern: "req.query.$X" }, { pattern: "req.body.$X" }],
    sinks: [{ pattern: "exec($DATA, ...)" }, { pattern: "exec($DATA)" }],
    sanitizers: [{ pattern: "shellEscape($DATA)" }],
  },
};
const run = async (src: string) =>
  new RuleEngine(pool).runRules([cmdInjection], new Map(), "app.ts", "typescript", src, () => {});

describe("taint analysis", () => {
  it("direct source into sink", async () => {
    const fs = await run("function h(req, res) { exec(req.query.cmd); }");
    expect(fs).toHaveLength(1);
    expect(fs[0].trace!.length).toBeGreaterThanOrEqual(2);
  });
  it("flows through assignment and template interpolation", async () => {
    const fs = await run([
      "function h(req, res) {",
      "  const userCmd = req.query.cmd;",
      "  const full = `ls ${userCmd}`;",
      "  exec(full);",
      "}",
    ].join("\n"));
    expect(fs).toHaveLength(1);
    expect(fs[0].startLine).toBe(4);
    const notes = fs[0].trace!.map((t) => t.note);
    expect(notes[0]).toBe("source");
    expect(notes[notes.length - 1]).toBe("sink");
    expect(fs[0].trace!.length).toBeGreaterThanOrEqual(4); // source, 2 assignments, sink
  });
  it("sanitizer kills the flow", async () => {
    const fs = await run([
      "function h(req, res) {",
      "  const c = shellEscape(req.query.cmd);",
      "  exec(c);",
      "}",
    ].join("\n"));
    expect(fs).toHaveLength(0);
  });
  it("clean variables do not alert; separate functions are separate units", async () => {
    const fs = await run([
      "function a(req) { const x = req.query.cmd; }",
      "function b() { const x = 'safe'; exec(x); }",
    ].join("\n"));
    expect(fs).toHaveLength(0);
  });
  it("sanitizer at the sink argument kills the flow", async () => {
    const fs = await run("function h(req){ exec(shellEscape(req.query.cmd)); }");
    expect(fs).toHaveLength(0);
  });
  it("works with extends-sources merged in", async () => {
    const extra = new Map([["typescript" as const, [{ pattern: "ctx.params.$X" }]]]);
    const fs = await new RuleEngine(pool).runRules(
      [cmdInjection], extra, "a.ts", "typescript",
      "function h(ctx){ exec(ctx.params.id); }", () => {});
    expect(fs).toHaveLength(1);
  });

  it("reports through the unsanitized source when a sibling source is sanitizer-wrapped", async () => {
    const fs = await run("function h(req){ exec(shellEscape(req.query.a) + req.query.b); }");
    expect(fs).toHaveLength(1);
    expect(fs[0].trace![0].note).toBe("source");
    expect(fs[0].trace![0].snippet).toContain("req.query.b");
  });

  it("a function VALUE is not tainted data just because its body reads a source", async () => {
    // Juice Shop: `const check = () => req.body.password === ''` made `check`
    // tainted, and the name then leaked into unrelated sinks. The function's
    // body is analyzed as its own unit; the binding holds code, not data.
    const fs = await run("function h(req){ const check = () => req.query.cmd === ''; exec(check); }");
    expect(fs).toHaveLength(0);
    // control: a DATA binding from the same source still reports
    const data = await run("function h(req){ const check = req.query.cmd; exec(check); }");
    expect(data).toHaveLength(1);
    // Accepted gap (pinned): calling a local closure that RETURNS tainted data
    // (`exec(get())`) is not modelled — there is no return-value summary for
    // local closures, and the name-taint that used to cover it was the source
    // of the false positive above.
    const called = await run("function h(req){ const get = () => req.query.cmd; exec(get()); }");
    expect(called).toHaveLength(0);
  });

  it("reports a sink inside a closure over a tainted local of the enclosing unit", async () => {
    const fs = await run("function h(req){ const c = req.query.a; [1].forEach(() => exec(c)); }");
    expect(fs).toHaveLength(1);
  });

  it("a nested function's own bindings do not leak out of it: inner shadowing no longer clears the outer name", async () => {
    // Formerly a pinned FALSE NEGATIVE (the inner `const x = "safe"` cleared the
    // outer tainted `x`). A nested function body is now a scope for the
    // enclosing walk: what it binds is dropped when the walk leaves it.
    const fs = await run(
      'function h(req){ const x = req.query.cmd; function g(){ const x = "safe"; } exec(x); }',
    );
    expect(fs).toHaveLength(1);
  });

  it("a closure's PLAIN assignment to an outer variable carries out of it (callbacks, promise executors)", async () => {
    // Final review, Important #1: restoring the whole name map on leaving a
    // nested body also dropped legitimate closure writes to OUTER variables.
    const forEach = await run(
      "function h(req){ let cmd = 'ls'; Object.keys(req.body).forEach(k => { cmd = req.body.x; }); exec(cmd); }",
    );
    expect(forEach).toHaveLength(1);
    const promise = await run(
      "async function h(req){ let cmd; await new Promise(r => { cmd = req.query.y; r(); }); exec(cmd); }",
    );
    expect(promise).toHaveLength(1);
    // control: a DECLARATION inside the closure shadows and stays inside it
    const shadow = await run(
      "function h(req){ let cmd = 'ls'; [1].forEach(() => { const cmd = req.query.y; }); exec(cmd); }",
    );
    expect(shadow).toHaveLength(0);
  });

  it("taint bound inside one function never reaches a sibling function (python module unit)", async () => {
    // PyGoat: `os = request.POST.get('os')` inside cmd_lab tainted the NAME
    // `os`, and the module-level walk carried it into ssti_lab's unrelated
    // `os.path.join(...)`. Siblings are separate scopes.
    const pyRule: Rule = {
      id: "py.file-write", severity: "high", languages: ["python"], message: "m",
      taint: { sources: [{ pattern: "request.POST.get($X)" }], sinks: [{ pattern: "open($DATA, ...)" }] },
    };
    const src = [
      "import os",
      "def cmd_lab(request):",
      "    os = request.POST.get('os')",
      "    print(os)",
      "def ssti_lab():",
      "    filename = os.path.join('/srv', 'fixed.html')",
      "    open(filename, 'w+')",
    ].join("\n");
    const fs = await new RuleEngine(pool).runRules([pyRule], new Map(), "a.py", "python", src, () => {});
    expect(fs).toHaveLength(0);
    // control: the same flow INSIDE one function still reports
    const same = src.replace("def ssti_lab():\n", "");
    const one = await new RuleEngine(pool).runRules([pyRule], new Map(), "a.py", "python", same.replace(
      "    filename = os.path", "    filename = os.path",
    ), () => {});
    expect(one).toHaveLength(1);
  });

  it("python: a for-loop target is tainted by a tainted iterable (Plan 9 Task 4)", async () => {
    const pyRule: Rule = {
      id: "py.cmd-injection", severity: "critical", languages: ["python"],
      message: "user input reaches os.system", cwe: "CWE-78",
      taint: { sources: [{ pattern: "input()" }], sinks: [{ pattern: "os.system($DATA)" }] },
    };
    const fs = await new RuleEngine(pool).runRules(
      [pyRule], new Map(), "app.py", "python",
      ["def handler():", "    for part in input().split():", "        os.system(part)", "    for k in range(3):", "        os.system(k)", ""].join("\n"), () => {});
    expect(fs.map((f) => f.startLine)).toEqual([3]);
  });
  it("follows a python assignment hop via the python executor's assignmentSpecs", async () => {
    const pyRule: Rule = {
      id: "py.cmd-injection", severity: "critical", languages: ["python"],
      message: "user input reaches os.system", cwe: "CWE-78",
      taint: { sources: [{ pattern: "input()" }], sinks: [{ pattern: "os.system($DATA)" }] },
    };
    const fs = await new RuleEngine(pool).runRules(
      [pyRule], new Map(), "app.py", "python",
      ["def handler():", "    data = input()", "    os.system(data)", ""].join("\n"), () => {});
    expect(fs).toHaveLength(1);
    expect(fs[0].startLine).toBe(3);
    const notes = fs[0].trace!.map((t) => t.note);
    expect(notes[0]).toBe("source");
    expect(notes).toContain("assignment to data");
    expect(notes[notes.length - 1]).toBe("sink");
  });

  it("distinguishes identical sinks in two arrow functions via enclosingFunctionName's declarator fallback", async () => {
    const fs = await run([
      "const alpha = (req) => { exec(req.query.cmd); };",
      "const beta = (req) => { exec(req.query.cmd); };",
    ].join("\n"));
    expect(fs).toHaveLength(2);
    expect(fs[0].fingerprint).not.toBe(fs[1].fingerprint);
  });

  it("warns once per engine lifetime for an uncompilable taint pattern, not once per file scanned (I1)", async () => {
    const badTaint: Rule = {
      id: "bad.taint-sink", severity: "high", languages: ["typescript", "javascript"],
      message: "bad sink pattern", cwe: "CWE-78",
      taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "def nope(:" }] },
    };
    const eng = new RuleEngine(pool);
    const warns: string[] = [];
    await eng.runRules([badTaint], new Map(), "a.ts", "typescript", "exec(1);", (m) => warns.push(m));
    await eng.runRules([badTaint], new Map(), "b.ts", "typescript", "exec(2);", (m) => warns.push(m));
    await eng.runRules([badTaint], new Map(), "c.ts", "typescript", "exec(3);", (m) => warns.push(m));
    expect(warns.filter((w) => w.includes("bad.taint-sink"))).toHaveLength(1);
  });

  it("does not inline grammar node-type literals in taint.ts (per-language executor invariant)", () => {
    const taintPath = fileURLToPath(new URL("../src/taint.ts", import.meta.url));
    const src = readFileSync(taintPath, "utf8");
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
        // the one documented exception (spec §9.3): `pair` is a doc-comment
        // parameter name in taint.ts, not a node type
        if (`${q}${t}${q}` === "`pair`") continue;
        expect(src, `taint.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
    // catch-all: no quoted snake_case grammar node-type literal at all, in any
    // of the three JS string quotings
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
  });
});

// NOTE on the fixtures below: most use the RHS `req.query.opts`, a real
// property access, to isolate the destructuring-propagation question (this
// rule's source patterns are `req.query.$X` / `req.body.$X`) from the
// bare-object-source question, which its own describe block below covers.
describe("destructuring propagation (Plan 3)", () => {
  it("object destructuring of a tainted source taints the bound names", async () => {
    const fs = await run("function h(req) { const { cmd } = req.query.opts; exec(cmd); }");
    expect(fs).toHaveLength(1);
    const notes = fs[0].trace!.map((t) => t.note);
    expect(notes[0]).toBe("source");
    expect(notes.some((n) => /assignment to cmd/.test(n ?? ""))).toBe(true);
  });
  it("clean destructuring does not taint, and renamed bindings work", async () => {
    expect(await run('function h() { const { cmd } = { cmd: "safe" }; exec(cmd); }')).toHaveLength(0);
    const fs = await run("function h(req) { const { cmd: c2 } = req.query.opts; exec(c2); }");
    expect(fs).toHaveLength(1);
  });
  it("binds every leaf of the pattern, and a clean RHS clears each of them", async () => {
    // field-INsensitive over-taint: both names take the whole-RHS taint
    expect(await run("function h(req) { const { a, b } = req.query.opts; exec(b); }")).toHaveLength(1);
    expect(await run("function h(req) { const [x, y] = req.query.opts; exec(y); }")).toHaveLength(1);
    // a clean RHS clears EVERY name the pattern binds (`defaults` rather than
    // an object literal spelling out `a`/`b`: taint is keyed by leaf text, so
    // a literal repeating the bound names would read as tainted — the
    // pre-existing text-keying imprecision, not a destructuring question)
    expect(await run([
      "function h(req) {",
      "  let a, b;",
      "  ({ a, b } = req.query.opts);",
      "  ({ a, b } = defaults);",
      "  exec(b);",
      "}",
    ].join("\n"))).toHaveLength(0);
  });
  it("does not bind (and so does not clear) identifiers a pattern only reads", async () => {
    // default-value expression: `user` is READ by the pattern, not bound by it,
    // so the clean RHS must not clear its taint
    expect(await run(
      "function h(req) { let user = req.query.x; const { a = user } = {}; exec(user); }",
    )).toHaveLength(1);
    // computed key: `k` is READ, not bound
    expect(await run(
      "function h(req) { let k = req.query.x; const { [k]: v } = {}; exec(k); }",
    )).toHaveLength(1);
    // array-pattern default binds its LEFT and reads its RIGHT
    expect(await run(
      "function h(req) { let fb = req.query.x; const [p = fb] = []; exec(fb); }",
    )).toHaveLength(1);
    // ...while the binding side of the very same pattern still binds
    expect(await run(
      "function h(req) { const { a = 1, b } = req.query.opts; exec(a); }",
    )).toHaveLength(1);
    const py: Rule = {
      id: "py.cmd-injection", severity: "critical", languages: ["python"],
      message: "m", cwe: "CWE-78",
      taint: { sources: [{ pattern: "input()" }], sinks: [{ pattern: "os.system($DATA)" }] },
    };
    // python subscript/attribute targets are reads, not name bindings
    const fs = await new RuleEngine(pool).runRules(
      [py], new Map(), "app.py", "python",
      ["def h():", "    k = input()", "    a, obj[k] = safe()", "    os.system(k)", ""].join("\n"),
      () => {});
    expect(fs).toHaveLength(1);
  });

  it("follows a python tuple destructure via the python executor's pattern types", async () => {
    const pyRule: Rule = {
      id: "py.cmd-injection", severity: "critical", languages: ["python"],
      message: "user input reaches os.system", cwe: "CWE-78",
      taint: { sources: [{ pattern: "input()" }], sinks: [{ pattern: "os.system($DATA)" }] },
    };
    const fs = await new RuleEngine(pool).runRules(
      [pyRule], new Map(), "app.py", "python",
      ["def handler():", "    a, b = input()", "    os.system(b)", ""].join("\n"), () => {});
    expect(fs).toHaveLength(1);
    expect(fs[0].trace!.map((t) => t.note)).toContain("assignment to b");
  });
});

// Task 10 fix round 1, Ruling A: `const { a } = req.query` — destructuring
// straight off the BARE source object, no property access at all — is the
// live-NodeGoat shape (`const { userId } = req.params`) that the vendored
// e2e fixture's simplified shapes sidestepped. `compileTaint` derives
// `req.query` from the rule's `req.query.$X` source pattern text and
// `propagateUnit` treats a destructuring RHS that root-matches it as a
// source, exactly as if each bound name had matched `req.query.<name>`.
describe("bare-object destructuring source (Task 10 Ruling A)", () => {
  it("const { userId } = req.query; exec(userId) fires", async () => {
    const fs = await run("function h(req) { const { userId } = req.query; exec(userId); }");
    expect(fs).toHaveLength(1);
    const notes = fs[0].trace!.map((t) => t.note);
    expect(notes[0]).toBe("source");
    expect(notes[notes.length - 1]).toBe("sink");
  });

  it("a renamed binding still fires: const { userId: u } = req.query", async () => {
    const fs = await run("function h(req) { const { userId: u } = req.query; exec(u); }");
    expect(fs).toHaveLength(1);
  });

  it("destructuring a clean object stays silent", async () => {
    const fs = await run(
      "function h(req) { const cleanObj = {}; const { a } = cleanObj; exec(a); }",
    );
    expect(fs).toHaveLength(0);
  });

  it("a PLAIN alias of the bare source object is still out of v1 scope (not destructuring)", async () => {
    const fs = await run("function h(req) { const q = req.query; exec(q.x); }");
    expect(fs).toHaveLength(0);
  });

  it("Python analog: tuple-unpacking a bare source object taints every bound name", async () => {
    const pyRule: Rule = {
      id: "py.cmd-injection", severity: "critical", languages: ["python"],
      message: "m", cwe: "CWE-78",
      taint: { sources: [{ pattern: "os.environ.$X" }], sinks: [{ pattern: "os.system($DATA)" }] },
    };
    const fs = await new RuleEngine(pool).runRules(
      [pyRule], new Map(), "app.py", "python",
      ["def h():", "    a, b = os.environ", "    os.system(a)", ""].join("\n"), () => {});
    expect(fs).toHaveLength(1);
  });

  // PINS THE BOUNDARY: `objectSourceOf` ROOT-matches the destructuring RHS and
  // attempts no contained/partial match (unlike taintOf's document-order
  // search), so a source object wrapped in any call is not a source object.
  // Documented on runTaintRule as an accepted v1 FALSE NEGATIVE; it matches
  // the matcher's all-or-nothing structural comparison, and closing it would
  // mean deciding which wrappers preserve taint — an object model this
  // analysis deliberately does not have.
  it("a source object wrapped in a call is NOT an object source: const { a } = pick(req.query) stays silent (accepted FN)", async () => {
    const fs = await run("function h(req) { const { a } = pick(req.query); exec(a); }");
    expect(fs).toHaveLength(0);
    // control: unwrap the SAME destructuring and it fires, so what is pinned
    // is the root-match requirement, not the shape of the example
    const control = await run("function h(req) { const { a } = req.query; exec(a); }");
    expect(control).toHaveLength(1);
  });

  // PINS THE BOUNDARY: taint is keyed by identifier TEXT and a "variable use"
  // is any leaf whose text matches, so a bound name reappearing as a property
  // of an unrelated object reads as the tainted variable. Ruling A widened
  // this (one destructure taints the name with no per-property access at all).
  // Documented on runTaintRule as an accepted v1 FALSE POSITIVE; only a real
  // binding/scope model would close it.
  it("leaf-text keying reports row.id as the tainted id: const { id } = req.query; exec(row.id) fires (accepted FP)", async () => {
    const fs = await run("function h(req) { const { id } = req.query; exec(row.id); }");
    expect(fs).toHaveLength(1);
    expect(fs[0].trace!.map((t) => t.note)[0]).toBe("source");
  });

  it("the live-NodeGoat cross-file shape: a route destructures req.query, then passes the bound name to a call whose callee summary reaches a sink", async () => {
    // Mirrors linker.test.ts's ROUTE/DAO constants but with the CALLER using
    // destructuring instead of direct `req.query.userId` member access — the
    // exact real-NodeGoat allocations.js shape (`const { userId } =
    // req.params; const { threshold } = req.query;`).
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
      "  const { userId } = req.query;",
      "  const dao = new AllocationsDAO(db);",
      "  dao.getByUserIdAndThreshold(userId, 10, cb);",
      "}",
    ].join("\n");
    const eng = new RuleEngine(pool);
    const facts: FileFacts[] = [];
    for (const [file, src] of Object.entries({ "routes/allocations.js": ROUTE, "data/allocations-dao.js": DAO })) {
      const tree = (await pool.parse("javascript", src))!;
      try {
        facts.push(await collectFileFacts(eng, [whereRule], new Map(), file, "javascript", tree.rootNode, () => {}));
      } finally { tree.delete(); }
    }
    const linked = linkAcrossFiles([whereRule], facts, () => {});
    expect(linked).toHaveLength(1);
    expect(linked[0]!.file).toBe("data/allocations-dao.js");
    const notes = linked[0]!.trace!.map((t) => t.note ?? "");
    expect(notes[0]).toBe("source");
    expect(notes[notes.length - 1]).toBe("sink");
    eng.dispose();
  });
});

// W3a (Plan 5 Task 4): a `{ param-annotation: N }` source seeds taint at the
// FUNCTION ENTRY of every parameter carrying that annotation. RULING: the seed
// is SOURCE-rooted (paramIndex null), not param-rooted — a Spring controller
// method is an entry point, so the taint originates at the parameter itself
// and needs no caller; source-rooted is also what makes the seed pass emit the
// intraprocedural finding AND record a CallArgSeed for the linker, both of
// which a param-rooted seed would suppress (the summary pass keeps
// paramIndex !== null and its flows only resolve for an actual caller).
describe("param-annotation sources (W3a)", () => {
  // inherit-sources: false isolates param-annotation seeding from the Plan 12
  // route-handler parameter sources (an unannotated handler parameter IS bound
  // by Spring, and those tests live in handler-params.test.ts).
  const sqli: Rule = {
    id: "java.sqli-annotated", severity: "critical", languages: ["java"], message: "m", cwe: "CWE-89",
    "inherit-sources": false,
    taint: {
      sources: [{ pattern: "request.getParameter($X)" }],
      paramAnnotations: ["RequestParam"],
      sinks: [{ pattern: "$STMT.executeQuery($DATA)" }],
    },
  };
  const runJava = async (src: string, rule: Rule = sqli) =>
    new RuleEngine(pool).runRules([rule], new Map(), "web/C.java", "java", src, () => {});

  const method = (params: string, body: string, methodAnnotation = "") =>
    ["class C {", `  ${methodAnnotation}`, `  void h(${params}) throws Exception {`, `    ${body}`, "  }", "}"].join("\n");

  it("an annotated parameter reaches an in-body sink; an unannotated sibling does not", async () => {
    const vulnerable = await runJava(
      method("@RequestParam String q, String other", "stmt.executeQuery(q);"),
    );
    expect(vulnerable).toHaveLength(1);
    const notes = vulnerable[0].trace!.map((t) => t.note);
    expect(notes[0]).toBe("source");
    expect(notes[notes.length - 1]).toBe("sink");
    expect(vulnerable[0].trace![0].snippet).toContain("RequestParam");

    // DISCRIMINATING NEGATIVE: same method, sink on the UNANNOTATED parameter.
    expect(
      await runJava(method("@RequestParam String q, String other", "stmt.executeQuery(other);")),
    ).toHaveLength(0);
  });

  it("both java annotation forms seed, and taint still flows through an assignment hop", async () => {
    for (const p of ["@RequestParam String q", '@RequestParam("q") String q']) {
      const fs = await runJava(method(p, 'String sql = "SELECT * FROM t WHERE id=" + q; stmt.executeQuery(sql);'));
      expect(fs, p).toHaveLength(1);
      expect(fs[0].trace!.map((t) => t.note)).toContain("assignment to sql");
    }
  });

  it("a METHOD-level annotation of the same name seeds nothing (discriminating negative)", async () => {
    // @RequestMapping is not the rule's annotation, and — the real point —
    // annotating the METHOD with the rule's OWN annotation name still seeds no
    // parameter: the search is scoped to each parameter's subtree.
    expect(await runJava(method("String q", "stmt.executeQuery(q);", '@RequestMapping("/x")'))).toHaveLength(0);
    expect(await runJava(method("String q", "stmt.executeQuery(q);", "@RequestParam"))).toHaveLength(0);
  });

  it("an annotation the rule does not name seeds nothing", async () => {
    expect(await runJava(method("@Valid String q", "stmt.executeQuery(q);"))).toHaveLength(0);
  });

  it("sanitizers kill an annotation-seeded flow exactly as they kill a pattern-source one", async () => {
    // An annotation-seeded root is an ORDINARY entry of propagateUnit's
    // `tainted` map, so every kill path the walk already has must apply to it.
    // Without this test a regression that routed annotation roots around
    // `sanitizedPath` / the clean-reassignment clear would pass the whole
    // suite: the positive cases above would still fire and the negatives
    // above would still be silent.
    const sanitized: Rule = {
      id: "java.sqli-sanitized", severity: "critical", languages: ["java"], message: "m",
      taint: {
        sources: [], paramAnnotations: ["RequestParam"],
        sinks: [{ pattern: "$STMT.executeQuery($DATA)" }],
        sanitizers: [{ pattern: "escape($DATA)" }],
      },
    };
    // BASELINE, same rule, same method shape: without the sanitizer it fires.
    expect(await runJava(method("@RequestParam String q", "stmt.executeQuery(q);"), sanitized))
      .toHaveLength(1);
    // Kill 1 — sanitizer wrapping the sink argument directly.
    expect(await runJava(method("@RequestParam String q", "stmt.executeQuery(escape(q));"), sanitized))
      .toHaveLength(0);
    // Kill 2 — the seeded name reassigned to its own sanitized value.
    expect(await runJava(
      method("@RequestParam String q", "q = escape(q); stmt.executeQuery(q);"), sanitized,
    )).toHaveLength(0);
    // Kill 3 — sanitized through an intermediate local.
    expect(await runJava(
      method("@RequestParam String q", "String s = escape(q); stmt.executeQuery(s);"), sanitized,
    )).toHaveLength(0);
    // Kill 4 — clean reassignment clears the seed (no sanitizer involved).
    expect(await runJava(
      method("@RequestParam String q", 'q = "constant"; stmt.executeQuery(q);'), sanitized,
    )).toHaveLength(0);
  });

  it("a rule whose ONLY sources are param-annotations still compiles and fires", async () => {
    const onlyAnnotated: Rule = {
      id: "java.sqli-only-annotated", severity: "critical", languages: ["java"], message: "m",
      taint: { sources: [], paramAnnotations: ["PathVariable"], sinks: [{ pattern: "$STMT.executeQuery($DATA)" }] },
    };
    expect(await runJava(method('@PathVariable("id") String id', "stmt.executeQuery(id);"), onlyAnnotated))
      .toHaveLength(1);
  });

  it("the seed is inert for a language whose executor declares no paramAnnotationSpec", async () => {
    const py: Rule = {
      id: "py.annotated", severity: "high", languages: ["python"], message: "m",
      taint: { sources: [], paramAnnotations: ["RequestParam"], sinks: [{ pattern: "os.system($DATA)" }] },
    };
    const fs = await new RuleEngine(pool).runRules(
      [py], new Map(), "app.py", "python",
      ["def h(q):", "    os.system(q)", ""].join("\n"), () => {});
    expect(fs).toHaveLength(0);
  });

  it("composes with the linker: an annotated controller parameter passed to a DAO in another file links", async () => {
    // Proves the source-rooted ruling end to end. A param-ROOTED seed would
    // produce a summary flow instead of a CallArgSeed, and with no caller of
    // `lookup` anywhere the linker would have nothing to join it to.
    const rule: Rule = {
      id: "java.sqli-linked", severity: "critical", languages: ["java"], message: "m",
      taint: { sources: [], paramAnnotations: ["RequestParam"], sinks: [{ pattern: "$STMT.executeQuery($DATA)" }] },
    };
    const CONTROLLER = [
      "package web;",
      "class UserController {",
      "  void lookup(@RequestParam String q, dao.UserDao dao) throws Exception {",
      "    dao.findById(q);",
      "  }",
      "}",
    ].join("\n");
    const DAO = [
      "package dao;",
      "public class UserDao {",
      "  java.sql.Statement stmt;",
      "  public void findById(String id) throws Exception {",
      '    String sql = "SELECT * FROM users WHERE id = \'" + id + "\'";',
      "    stmt.executeQuery(sql);",
      "  }",
      "}",
    ].join("\n");
    const eng = new RuleEngine(pool);
    const facts: FileFacts[] = [];
    for (const [file, src] of Object.entries({ "web/UserController.java": CONTROLLER, "dao/UserDao.java": DAO })) {
      const tree = (await pool.parse("java", src))!;
      try {
        facts.push(await collectFileFacts(eng, [rule], new Map(), file, "java", tree.rootNode, () => {}));
      } finally { tree.delete(); }
    }
    // The caller half exists because the seeded parameter is source-rooted.
    const seeds = facts.flatMap((f) => f.seeds);
    expect(seeds.map((s) => `${s.calleeName}#${s.argIndex}`)).toEqual(["findById#0"]);

    const linked = linkAcrossFiles([rule], facts, () => {});
    expect(linked).toHaveLength(1);
    expect(linked[0]!.file).toBe("dao/UserDao.java");
    expect(linked[0]!.metadata?.interprocedural).toBe(true);
    const notes = linked[0]!.trace!.map((t) => t.note ?? "");
    expect(notes[0]).toBe("source");
    expect(notes.some((n) => n.startsWith("call findById"))).toBe(true);
    expect(notes[notes.length - 1]).toBe("sink");
    expect(new Set(linked[0]!.trace!.map((t) => t.file)))
      .toEqual(new Set(["web/UserController.java", "dao/UserDao.java"]));
    eng.dispose();
  });
});

describe("propagateUnit roots and call-arg hooks (Plan 3)", () => {
  it("parameter roots reach sinks with paramIndex intact, and tainted call args fire the hook", async () => {
    const tree = (await pool.parse("typescript", [
      "function inner(userId) { exec(`ls ${userId}`); post(userId); dao.getById(1, userId); }",
    ].join("\n")))!;
    const eng = new RuleEngine(pool);
    const ct = await compileTaint(eng, cmdInjection, "typescript", new Map(), () => {});
    const unit = functionUnits(tree.rootNode, "typescript")[0];
    const calls: Array<{ callee: string; arg: number; paramIndex: number | null }> = [];
    const roots = new Map([["userId", { steps: [{ file: "a.ts", line: 1, snippet: "userId", note: "param userId" }], paramIndex: 0 }]]);
    const hits = propagateUnit(unit, roots, ct, "a.ts", "typescript", {
      onTaintedCallArg: (callee, arg, incoming) => calls.push({ callee, arg, paramIndex: incoming.paramIndex }),
    });
    expect(hits).toHaveLength(1);                        // exec(`ls ${userId}`)
    expect(hits[0].incoming.paramIndex).toBe(0);
    expect(calls.some((c) => c.callee === "post" && c.arg === 0 && c.paramIndex === 0)).toBe(true);
    // callee name is the LAST identifier leaf: a member call reports the method
    expect(calls.some((c) => c.callee === "getById" && c.arg === 1 && c.paramIndex === 0)).toBe(true);
    expect(calls.some((c) => c.callee === "dao")).toBe(false);
    tree.delete(); eng.dispose();
  });
});

describe("out-argument taint sources (Plan 12 Task 3)", () => {
  const stored: Rule = {
    id: "go.stored", severity: "medium", languages: ["go"], message: "m", "inherit-sources": false,
    taint: { sources: [{ pattern: "$R.Scan(...)", taints: "address-args" }], sinks: [{ pattern: "$DB.Exec($DATA, ...)" }] },
  } as Rule;
  const run = (src: string) => new RuleEngine(pool).runRules([stored], new Map(), "a.go", "go", src, () => {});
  it("each &x argument of a matching call becomes tainted from that point", async () => {
    const src = [
      "package main",
      "func h(db *sql.DB, rows *sql.Rows) {",
      "\tvar name string",
      "\tdb.Exec(\"DELETE FROM t WHERE n='\" + name + \"'\")",
      "\trows.Scan(&name, &id)",
      "\tdb.Exec(\"DELETE FROM t WHERE n='\" + name + \"'\")",
      "\tdb.Exec(\"DELETE FROM t WHERE n=$1\", name)",
      "\trows.Scan()",
      "}",
    ].join("\n");
    expect((await run(src)).map((f) => f.startLine)).toEqual([6]);
  });
  it("a matching call as a plain expression is not itself a source", async () => {
    const src = "package main\nfunc h(db *sql.DB, rows *sql.Rows) {\n\terr := rows.Scan(&x)\n\tdb.Exec(\"x\" + err.Error())\n}\n";
    expect(await run(src)).toEqual([]);
  });
});

describe("field-reads-clean (Plan 13)", () => {
  const rule = (fieldReadsClean: boolean, lang: "csharp" | "typescript"): Rule => ({
    id: "t.log", severity: "low", languages: [lang], message: "m", "inherit-sources": false,
    taint: { sources: [{ pattern: "$X.Password" }, { pattern: "$X.password" }], sinks: [{ pattern: "Log($DATA)" }], ...(fieldReadsClean ? { fieldReadsClean: true } : {}) },
  }) as Rule;
  const lines = async (r: Rule, lang: string, src: string) =>
    (await new RuleEngine(pool).runRules([r], new Map(), "a", lang as never, src, () => {})).map((f) => f.startLine);
  const cs = [
    "class A {",
    "  void F(User add) {",
    "    var mail = new MailRequest { Body = \"pw: \" + add.Password };",
    "    Log(mail.To);",
    "    Log(mail);",
    "    Log(add.Password);",
    "  }",
    "}",
  ].join("\n");
  it("csharp: a different field of an object tainted as a whole is not tainted; the object and the secret field are", async () => {
    expect(await lines(rule(true, "csharp"), "csharp", cs)).toEqual([5, 6]);
    expect(await lines(rule(false, "csharp"), "csharp", cs)).toEqual([4, 5, 6]);
  });
  it("a METHOD call on a tainted value stays tainted (Plan 13 review I3)", async () => {
    const csSrc = "class A {\n  void F(User add) {\n    var pw = add.Password;\n    Log(pw.Trim());\n    Log(pw.ToString());\n  }\n}\n";
    expect(await lines(rule(true, "csharp"), "csharp", csSrc)).toEqual([4, 5]);
    const tsSrc = "function f(user) {\n  const pw = user.password;\n  Log(pw.trim());\n  Log([pw].join(','));\n}\n";
    expect(await lines(rule(true, "typescript"), "typescript", tsSrc)).toEqual([3, 4]);
  });
  it("a member read of a variable that HOLDS the secret stays tainted (Plan 13 minor)", async () => {
    const csSrc = "class A {\n  void F(User add) {\n    var pw = add.Password;\n    Log(pw.Length);\n    var t = pw.Trim();\n    Log(t.Length);\n    var mail = new Mail { Body = pw };\n    Log(mail.To);\n  }\n}\n";
    expect(await lines(rule(true, "csharp"), "csharp", csSrc)).toEqual([4, 6]);
    const tsSrc = "function f(user) {\n  const pw = user.password;\n  Log(pw.length);\n  const m = { body: pw };\n  Log(m.to);\n}\n";
    expect(await lines(rule(true, "typescript"), "typescript", tsSrc)).toEqual([3]);
  });
  it("typescript: the same, through a member read of an object literal", async () => {
    const ts = "function f(user) {\n  const mail = { body: user.password };\n  Log(mail.to);\n  Log(mail);\n}\n";
    expect(await lines(rule(true, "typescript"), "typescript", ts)).toEqual([4]);
  });
});

describe("sanitizer patterns honour the rule's constraints (depth phase 1)", () => {
  const rule = {
    id: "t.cmd", severity: "high", languages: ["javascript"], message: "m", "inherit-sources": false,
    constraints: [{ metavar: "ESC", matches: "^escape" }],
    taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "exec($DATA)" }], sanitizers: [{ pattern: "$ESC($X)" }] },
  } as unknown as Rule;
  const lines = async (src: string) =>
    (await new RuleEngine(pool).runRules([rule], new Map(), "a.js", "javascript", src, () => {})).map((f) => f.startLine);
  it("a call whose name satisfies the constraint sanitizes; any other call does not", async () => {
    expect(await lines("exec(escapeShell(req.query.a));\nexec(wrap(req.query.a));\n")).toEqual([2]);
  });
  it("a constraint on a SINK metavar does not filter a sanitizer that reuses that metavar (final review I8b)", async () => {
    const r = {
      id: "t.cmd2", severity: "high", languages: ["javascript"], message: "m", "inherit-sources": false,
      // Sink-side filter: only a bare identifier argument is a sink here.
      constraints: [{ metavar: "DATA", matches: "^[a-z]+$" }],
      taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "exec($DATA)" }], sanitizers: [{ pattern: "sanitize($DATA)" }] },
    } as unknown as Rule;
    const found = (await new RuleEngine(pool).runRules([r], new Map(), "a.js", "javascript",
      "const b = sanitize(req.query.a);\nexec(b);\nconst a = req.query.a;\nexec(a);\n", () => {})).map((f) => f.startLine);
    expect(found).toEqual([4]);
  });
});

describe("string literal content is not a variable use", () => {
  const rule = (lang: string, sources: string[], sinks: string[]): Rule => ({
    id: "t.lit", severity: "high", languages: [lang], message: "m", "inherit-sources": false,
    taint: { sources: sources.map((pattern) => ({ pattern })), sinks: sinks.map((pattern) => ({ pattern })) },
  }) as unknown as Rule;
  const lines = async (r: Rule, lang: string, file: string, src: string) =>
    (await new RuleEngine(pool).runRules([r], new Map(), file, lang as never, src, () => {})).map((f) => f.startLine);
  const php = rule("php", ["file_get_contents(...)"], ["print $DATA;", "echo $DATA;"]);
  const js = rule("javascript", ["req.query.$X"], ["res.send($DATA)"]);

  it("php: a string key equal to a tainted variable's name does not report (DVWA json_encode FP)", async () => {
    const src = [
      "<?php",
      "$result = file_get_contents('php://input');",
      "print json_encode (array (\"result\" => \"ok\"));",
      "echo \"result\";",
      "echo 'result';",
    ].join("\n");
    expect(await lines(php, "php", "a.php", src)).toEqual([]);
  });
  it("php: an interpolated variable inside a string still reports", async () => {
    const src = "<?php\n$result = file_get_contents('php://input');\nprint \"hello $result\";\necho \"x {$result} y\";\n";
    expect(await lines(php, "php", "a.php", src)).toEqual([3, 4]);
  });
  it("javascript: a string key or string equal to a tainted variable's name does not report", async () => {
    const src = [
      "function h(req, res) {",
      "  const result = req.query.x;",
      "  res.send(JSON.stringify({ \"result\": \"ok\" }));",
      "  res.send('result');",
      "  res.send(`result`);",
      "}",
    ].join("\n");
    expect(await lines(js, "javascript", "a.js", src)).toEqual([]);
  });
  it("javascript: a template substitution still reports", async () => {
    const src = "function h(req, res) {\n  const result = req.query.x;\n  res.send(`${result}`);\n  res.send(`a ${result.y} b`);\n}\n";
    expect(await lines(js, "javascript", "a.js", src)).toEqual([3, 4]);
  });
  it("python and kotlin: string interpolation still reports, a plain same-named string does not", async () => {
    const py = rule("python", ["request.args.get(...)"], ["exec($DATA)"]);
    const pySrc = "def h():\n    result = request.args.get('a')\n    exec(f\"x {result}\")\n    exec(\"result\")\n";
    expect(await lines(py, "python", "a.py", pySrc)).toEqual([3]);
    const kt = rule("kotlin", ["request.getParameter(...)"], ["exec($DATA)"]);
    const ktSrc = "fun h() {\n  val result = request.getParameter(\"a\")\n  exec(\"x $result\")\n  exec(\"x ${result}\")\n  exec(\"result\")\n}\n";
    expect(await lines(kt, "kotlin", "a.kt", ktSrc)).toEqual([3, 4]);
  });
});

describe("non-value positions carry no taint (FP tuning R3 / R4c)", () => {
  const javaRule = (scalar = false): Rule => ({
    id: "t.sql", severity: "high", languages: ["java"], message: "m",
    taint: { sources: [{ pattern: "request.getParameter($X)" }], sinks: [{ pattern: "$S.execute($DATA)" }], ...(scalar ? { scalarTaint: true } : {}) },
  });
  const src = [
    "class A {",
    "  void f(HttpServletRequest request, Statement stmt, boolean flag) {",
    "    String p = request.getParameter(\"p\");",
    "    String s1 = \"SELECT 1\" + (p != null ? \" AND x = ?\" : \"\");",
    "    stmt.execute(s1);",
    "    String s2 = p.isEmpty() ? \"a\" : \"b\";",
    "    stmt.execute(s2);",
    "    boolean b = p.equals(\"x\");",
    "    stmt.execute(\"x\" + b);",
    "    stmt.execute(\"x\" + (p instanceof String));",
    "    stmt.execute(\"x\" + p.length() + count(p) + list(p).size());",
    "    stmt.execute(request.getParameter(\"q\") == null ? \"a\" : \"b\");",
    "    String s3 = flag ? p : \"x\";",
    "    stmt.execute(s3);",
    "    stmt.execute(\"x\" + (flag ? \"y\" : p.trim()));",
    "    stmt.execute(\"x\" + p.substring(1));",
    "    stmt.execute(p.isBlank() ? \"a\" : p);",
    "  }",
    "}",
  ].join("\n");
  const run = async (r: Rule) =>
    (await new RuleEngine(pool).runRules([r], new Map(), "A.java", "java", src, () => {})).map((f) => f.startLine);
  it("ternary conditions, comparisons, instanceof, boolean and size calls are clean; branch values still propagate", async () => {
    expect(await run(javaRule())).toEqual([14, 15, 16, 17]);
  });
  it("user methods named count* / is* / has* that may build strings stay tainted (review I2)", async () => {
    const s = [
      "class A {",
      "  void f(HttpServletRequest request, Statement stmt) {",
      "    String p = request.getParameter(\"p\");",
      "    stmt.execute(countQuery(p));",
      "    stmt.execute(countFilter(p).trim());",
      "    stmt.execute(\"x\" + p.hasPart(\"y\"));",
      "    stmt.execute(\"x\" + isValidName(p) + p.isBlank() + \"k\".equals(p) + p.equals(\"k\"));",
      "  }",
      "}",
    ].join("\n");
    expect((await new RuleEngine(pool).runRules([javaRule()], new Map(), "A.java", "java", s, () => {})).map((f) => f.startLine)).toEqual([4, 5, 6]);
  });
  it("instanceof is a boolean; its pattern binding is not an assignment (review M8, accepted limit)", async () => {
    const s = [
      "class A {",
      "  void f(HttpServletRequest request, Statement stmt) {",
      "    Object o = request.getParameter(\"p\");",
      "    stmt.execute(\"x\" + (o instanceof String));",
      "    if (o instanceof String s) {",
      "      stmt.execute(\"x\" + s);",
      "      stmt.execute(\"x\" + o);",
      "    }",
      "  }",
      "}",
    ].join("\n");
    // The pattern variable `s` is not tracked (no assignment spec binds it): a false negative
    // the engine accepts; the original `o` still reports.
    expect((await new RuleEngine(pool).runRules([javaRule()], new Map(), "A.java", "java", s, () => {})).map((f) => f.startLine)).toEqual([7]);
  });
  it("a scalar-taint rule keeps the old behaviour", async () => {
    expect(await run(javaRule(true))).toEqual([5, 7, 9, 10, 11, 12, 14, 15, 16, 17]);
  });
  it("a sink matched as a whole call is not vetoed by its own name", async () => {
    const r: Rule = {
      id: "t.re", severity: "high", languages: ["java"], message: "m",
      taint: { sources: [{ pattern: "request.getParameter($X)" }], sinks: [{ pattern: "Pattern.matches(...)" }] },
    };
    const s = "class A {\n  void f(HttpServletRequest request) {\n    String p = request.getParameter(\"p\");\n    Pattern.matches(p, \"x\");\n  }\n}\n";
    expect((await new RuleEngine(pool).runRules([r], new Map(), "A.java", "java", s, () => {})).map((f) => f.startLine)).toEqual([4]);
  });
});

describe("ruby taint (inline rule; Rails-shaped snippets)", () => {
  const rbRule: Rule = {
    id: "t.rb-cmd", severity: "critical", languages: ["ruby"], message: "m", "inherit-sources": false,
    taint: {
      sources: [{ pattern: "params" }],
      sinks: [{ pattern: "system($DATA)" }],
      sanitizers: [{ pattern: "Shellwords.escape($DATA)" }],
    },
  } as unknown as Rule;
  const rbLines = async (src: string) =>
    (await new RuleEngine(pool).runRules([rbRule], new Map(), "app/controllers/x_controller.rb", "ruby", src, () => {}))
      .map((f) => f.startLine);
  const action = (...body: string[]) => ["class XController < ApplicationController", "  def run", ...body.map((b) => `    ${b}`), "  end", "end", ""].join("\n");

  it("a bare `params` source taints a nested element reference", async () => {
    expect(await rbLines(action("system(params[:a][:b])"))).toEqual([3]);
  });
  it("source -> local -> sink", async () => {
    expect(await rbLines(action("x = params[:c]", "system(x)"))).toEqual([4]);
  });
  it("interpolation of an element reference and of an instance variable propagates", async () => {
    expect(await rbLines(action('system("ls #{params[:d]}")'))).toEqual([3]);
    expect(await rbLines(action("@cmd = params[:c]", 'system("x #{@cmd}")'))).toEqual([4]);
  });
  it("a call without parentheses is the same sink", async () => {
    expect(await rbLines(action('system "ls #{params[:d]}"'))).toEqual([3]);
  });
  it("a ternary's consequence is tainted, its `?` condition is not a value", async () => {
    expect(await rbLines(action('path = params[:u].present? ? params[:u] : "/"', "system(path)"))).toEqual([4]);
    expect(await rbLines(action('path = params[:u].present? ? "/a" : "/"', "system(path)"))).toEqual([]);
    // direct: the condition alone reaches the sink only as a non-value position
    expect(await rbLines(action('system(params[:u].present? ? "/a" : "/")'))).toEqual([]);
    expect(await rbLines(action('system(params[:u] == "x" ? "/a" : "/")'))).toEqual([]);
    expect(await rbLines(action('system(params[:u].present? ? params[:u] : "/")'))).toEqual([3]);
  });
  it("clean counterparts: literals, and a reassignment that clears", async () => {
    expect(await rbLines(action('system("ls", "-l")'))).toEqual([]);
    expect(await rbLines(action("x = params[:c]", 'x = "safe"', "system(x)"))).toEqual([]);
    expect(await rbLines(action('system("params")'))).toEqual([]);
  });
  it("a block reads its enclosing locals (closure)", async () => {
    expect(await rbLines(action("cmd = params[:c]", "items.each { |i| system(cmd) }"))).toEqual([4]);
    expect(await rbLines(action("cmd = params[:c]", "items.each do |i|", "  system(cmd)", "end"))).toEqual([5]);
    expect(await rbLines(action('cmd = "ls"', "items.each { |i| system(cmd) }"))).toEqual([]);
  });
  it("an assignment inside a block to an outer name is visible afterwards (no `declares`)", async () => {
    expect(await rbLines(action("cmd = nil", "items.each { |i| cmd = params[:c] }", "system(cmd)"))).toEqual([5]);
  });
  it("`||` / `&&` / `or` return an operand, so taint flows through them", async () => {
    expect(await rbLines(action('x = params[:c] || "ls"', "system(x)"))).toEqual([4]);
    expect(await rbLines(action("system(params[:c] || 'ls')"))).toEqual([3]);
    expect(await rbLines(action("system(ok && params[:c])"))).toEqual([3]);
    expect(await rbLines(action("x = (params[:c] or 'ls')", "system(x)"))).toEqual([4]);
    // clean twins
    expect(await rbLines(action('x = opts[:c] || "ls"', "system(x)"))).toEqual([]);
    expect(await rbLines(action("system(ok && 'ls')"))).toEqual([]);
  });
  // Was a pinned residual (it.fails) until E2 bound block parameters in the block's own scope.
  it("a block parameter shadowing a tainted outer local is clean", async () => {
    expect(await rbLines(action("cmd = params[:c]", "items.each { |cmd| system(cmd) }"))).toEqual([]);
  });
  // E2 (spec §6.2): `{ call: lhs [block, parameters], rhs receiver }` — block
  // parameters hold what the receiver holds, bound INSIDE the block's scope.
  // Every positive has a clean twin.
  describe("block parameters (E2 selector-path assignment spec)", () => {
    it("a block parameter takes the receiver's taint; a clean receiver gives a clean parameter", async () => {
      expect(await rbLines(action("params[:ids].each { |id| system(id) }"))).toEqual([3]);
      expect(await rbLines(action("opts[:ids].each { |id| system(id) }"))).toEqual([]);
      expect(await rbLines(action("params[:ids].map { |i| system(i) }"))).toEqual([3]);
      expect(await rbLines(action("items.map { |i| system(i * 2) }"))).toEqual([]);
    });
    it("a do_block and a brace block behave the same", async () => {
      expect(await rbLines(action("params.each do |k, v|", "  system(v)", "end"))).toEqual([4]);
      expect(await rbLines(action("params.each { |k, v| system(v) }"))).toEqual([3]);
      expect(await rbLines(action("opts.each do |k, v|", "  system(v)", "end"))).toEqual([]);
      expect(await rbLines(action("opts.each { |k, v| system(v) }"))).toEqual([]);
    });
    it("iterator-agnostic: every parameter holds the receiver (each_with_index's index too, an over-approximation)", async () => {
      expect(await rbLines(action("params[:ids].each_with_index { |x, i| system(x) }"))).toEqual([3]);
      expect(await rbLines(action("params[:ids].each_with_index { |x, i| system(i) }"))).toEqual([3]);
      expect(await rbLines(action("opts[:ids].each_with_index { |x, i| system(x) }"))).toEqual([]);
    });
    it("a destructured block parameter binds every name it holds", async () => {
      expect(await rbLines(action("params[:pairs].each { |(a, b)| system(b) }"))).toEqual([3]);
      expect(await rbLines(action("params[:pairs].each_with_index { |(a, b), i| system(a) }"))).toEqual([3]);
      expect(await rbLines(action("opts[:pairs].each { |(a, b)| system(b) }"))).toEqual([]);
    });
    it("a receiver the iteration reads through a local carries its taint", async () => {
      expect(await rbLines(action("ids = params[:ids]", "ids.each { |id| system(id) }"))).toEqual([4]);
      expect(await rbLines(action('ids = ["a"]', "ids.each { |id| system(id) }"))).toEqual([]);
    });
    it("the plan's SQL shape: a block parameter of a tainted receiver reaches find_by_sql", async () => {
      const sqlRule = {
        ...rbRule, id: "t.rb-sql-e2",
        taint: { sources: [{ pattern: "params" }], sinks: [{ pattern: "$M.find_by_sql($DATA)" }], sanitizers: [] },
      } as unknown as Rule;
      const sql = async (src: string) =>
        (await new RuleEngine(pool).runRules([sqlRule], new Map(), "app/controllers/x_controller.rb", "ruby", src, () => {}))
          .map((f) => f.startLine);
      expect(await sql(action("params[:ids].each { |id| User.find_by_sql(id) }"))).toEqual([3]);
      expect(await sql(action("opts[:ids].each { |id| User.find_by_sql(id) }"))).toEqual([]);
    });
    it("the receiver `File` is clean: a block over it binds nothing tainted (harmless over-approximation)", async () => {
      expect(await rbLines(action("File.open(path) { |fh| system(fh.path) }"))).toEqual([]);
    });
    it("a block parameter shadows an outer local inside the block and leaves it intact afterwards", async () => {
      // tainted outer, clean receiver: shadowed inside the block (do_block too)
      expect(await rbLines(action("cmd = params[:c]", "items.each do |cmd|", "  system(cmd)", "end"))).toEqual([]);
      // a receiver-less block call still declares its parameter
      expect(await rbLines(action("cmd = params[:c]", "loop { |cmd| system(cmd) }"))).toEqual([]);
      // the outer local is not clobbered by the clean parameter after the block
      expect(await rbLines(action("cmd = params[:c]", "items.each { |cmd| cmd }", "system(cmd)"))).toEqual([5]);
      // nor by a tainted one: a clean outer stays clean after the block
      expect(await rbLines(action('cmd = "ls"', "params[:ids].each { |cmd| cmd }", "system(cmd)"))).toEqual([]);
    });
    it("a block parameter does not outlive its block", async () => {
      expect(await rbLines(action("params[:ids].each { |id| id }", "system(id)"))).toEqual([]);
      expect(await rbLines(action("params[:ids].each do |id|", "  id", "end", "system(id)"))).toEqual([]);
      // positive twin: inside the block it is tainted
      expect(await rbLines(action("params[:ids].each { |id| id }", "params[:ids].each { |id| system(id) }"))).toEqual([4]);
    });
    it("nested blocks bind each level in its own scope", async () => {
      expect(await rbLines(action("params[:rows].each { |row| row.each { |cell| system(cell) } }"))).toEqual([3]);
      expect(await rbLines(action("opts[:rows].each { |row| row.each { |cell| system(cell) } }"))).toEqual([]);
    });
  });
  it("a sanitizer kills the flow", async () => {
    expect(await rbLines(action("x = Shellwords.escape(params[:c])", "system(x)"))).toEqual([]);
    expect(await rbLines(action("system(Shellwords.escape(params[:c]))"))).toEqual([]);
  });
  it("operator assignment and multiple assignment carry taint", async () => {
    expect(await rbLines(action('x = "ls "', "x += params[:c]", "system(x)"))).toEqual([5]);
    expect(await rbLines(action("a, b = params[:c], 1", "system(a)"))).toEqual([4]);
  });
  // Task 8a P2: a call's METHOD name (LanguageSupport.nameOnlyChildren) is not a
  // read of a same-spelled local; its receiver and arguments still are.
  describe("a method name is not a variable read", () => {
    it("a call's method name spelled like a tainted local does not read it", async () => {
      expect(await rbLines(action("x = params[:c]", 'system(Foo.x("ls"))'))).toEqual([]);
      expect(await rbLines(action("x = params[:c]", "system(obj.x)"))).toEqual([]);
      expect(await rbLines(action("x = params[:c]", "system(self.x)"))).toEqual([]);
      expect(await rbLines(action("x = params[:c]", "system(obj&.x)"))).toEqual([]);
      expect(await rbLines(action("x = params[:c]", 'system(x("ls"))'))).toEqual([]);
      expect(await rbLines(action("x = params[:c]", 'system "#{Foo.x}"'))).toEqual([]);
    });
    it("receivers, arguments and bare locals still read", async () => {
      expect(await rbLines(action("x = params[:c]", "system(Foo.bar(x))"))).toEqual([4]);
      expect(await rbLines(action("x = params[:c]", "system(x.strip)"))).toEqual([4]);
      expect(await rbLines(action("x = params[:c]", "system(x&.strip)"))).toEqual([4]);
      expect(await rbLines(action("x = params[:c]", "system(x)"))).toEqual([4]);
      expect(await rbLines(action("x = params[:c]", 'system("#{x}")'))).toEqual([4]);
      expect(await rbLines(action("system(params[:x])"))).toEqual([3]);
      expect(await rbLines(action("system(params.fetch(:x))"))).toEqual([3]);
      // calling a tainted local (a proc) still reads it: it is the receiver
      expect(await rbLines(action("x = params[:c]", "system(x.())"))).toEqual([4]);
      expect(await rbLines(action("x = params[:c]", "system(x.call)"))).toEqual([4]);
      expect(await rbLines(action('x = "ls"', "system(x.call)"))).toEqual([]);
    });
  });
  // Task 8a P3: a pattern may omit a call's trailing block (omittableChildren).
  // A WHOLE-match sink then reads only what the pattern described: taint used
  // inside the omitted block is not the sink's data.
  it("a block-carrying call matches a block-less sink; a whole-call sink ignores taint inside the block", async () => {
    const pipe = {
      ...rbRule, id: "t.rb-pipe", constraints: [{ metavar: "PIPE", matches: "^[\"']\\s*\\|" }],
      taint: { sources: [{ pattern: "params" }], sinks: [{ pattern: "open($PIPE, ...)" }], sanitizers: [] },
    } as unknown as Rule;
    const run = async (src: string) =>
      (await new RuleEngine(pool).runRules([pipe], new Map(), "app/controllers/x_controller.rb", "ruby", src, () => {})).map((f) => f.startLine);
    expect(await run(action('open("| ls #{params[:y]}") { |f| f.read }'))).toEqual([3]);
    expect(await run(action('open("| ls") { |f| f.puts(params[:x]) }'))).toEqual([]);
    expect(await run(action('open("| ls #{params[:y]}")'))).toEqual([3]);
    // a $DATA sink over a block-carrying call
    expect(await rbLines(action("system(params[:c]) { |r| r }"))).toEqual([3]);
    expect(await rbLines(action('system("ls") { |r| params[:c] }'))).toEqual([]);
  });
  // Task 8a P1: `def` / `def self.` / `class` / `module` bodies are scope GATES
  // (LanguageSupport.scopeGates): no outer local is visible inside one and
  // nothing written inside one leaks out — unlike a block, which is a closure.
  // Instance / class / global variables and constants are not locals: they cross.
  describe("scope gates (def, class and module bodies)", () => {
    it("a method's local does not leak into a sibling method", async () => {
      const src = ["class A", "  def a; x = params[:c]; system(x); end", "  def b; system(x); end", "end", ""].join("\n");
      expect(await rbLines(src)).toEqual([2]);
      // positive twin: the same read in the same method fires
      expect(await rbLines(["class A", "  def a; x = params[:c]; system(x); end", "end", ""].join("\n"))).toEqual([2]);
    });
    it("a singleton method's local does not leak either", async () => {
      const src = ["class A", "  def self.a; x = params[:c]; end", "  def self.b; system(x); end", "end", ""].join("\n");
      expect(await rbLines(src)).toEqual([]);
      expect(await rbLines(["class A", "  def self.a; x = params[:c]; system(x); end", "end", ""].join("\n"))).toEqual([2]);
    });
    it("an outer local is not visible inside a def, a class or a module body", async () => {
      expect(await rbLines(["x = params[:c]", "def b; system(x); end", ""].join("\n"))).toEqual([]);
      expect(await rbLines(["x = params[:c]", "class B", "  system(x)", "end", ""].join("\n"))).toEqual([]);
      expect(await rbLines(["x = params[:c]", "module M", "  system(x)", "end", ""].join("\n"))).toEqual([]);
      // positive twin: a block (a closure) sees it
      expect(await rbLines(["x = params[:c]", "items.each { |i| system(x) }", ""].join("\n"))).toEqual([2]);
    });
    it("a class or module body's local does not leak out", async () => {
      expect(await rbLines(["class B", "  x = params[:c]", "end", "system(x)", ""].join("\n"))).toEqual([]);
      expect(await rbLines(["module M", "  x = params[:c]", "end", "system(x)", ""].join("\n"))).toEqual([]);
      expect(await rbLines(["class B", "  x = params[:c]", "  system(x)", "end", ""].join("\n"))).toEqual([3]);
    });
    it("a tainted outer local survives a def that reassigns the same name", async () => {
      expect(await rbLines(["x = params[:c]", 'def b; x = "ls"; end', "system(x)", ""].join("\n"))).toEqual([3]);
    });
    it("instance variables, globals and constants are not locals: they cross a gate", async () => {
      const iv = ["class A", "  def a; @cmd = params[:c]; end", "  def b; system(@cmd); end", "end", ""].join("\n");
      expect(await rbLines(iv)).toEqual([3]);
      expect(await rbLines(["$cmd = params[:c]", "def b; system($cmd); end", ""].join("\n"))).toEqual([2]);
      expect(await rbLines(["CMD = params[:c]", "class B", "  def b; system(CMD); end", "end", ""].join("\n"))).toEqual([3]);
      // clean twin
      expect(await rbLines(["class A", "  def a; @cmd = 'ls'; end", "  def b; system(@cmd); end", "end", ""].join("\n"))).toEqual([]);
    });
    it("file level: a method parameter named like a tainted top-level local is not that local", async () => {
      expect(await rbLines(["x = params[:c]", "def b(x) system(x) end", ""].join("\n"))).toEqual([]);
      expect(await rbLines(["x = params[:c]", "system(x)", "def b(x) end", ""].join("\n"))).toEqual([2]);
    });
    it("`class << self` inside a method is a gate: the outer local is hidden inside and restored after", async () => {
      const after = ["def a", "  x = params[:c]", "  class << self", '    x = "ls"', "  end", "  system(x)", "end", ""].join("\n");
      expect(await rbLines(after)).toEqual([6]);
      const inside = ["def a", "  x = params[:c]", "  class << self", "    system(x)", "  end", "end", ""].join("\n");
      expect(await rbLines(inside)).toEqual([]);
    });
    it("a `crosses` regex with the g / y flag is used statelessly", async () => {
      const gates = getLanguageSupport("ruby")!.scopeGates! as { types: readonly string[]; crosses?: RegExp };
      const saved = gates.crosses;
      try {
        for (const flags of ["g", "y"]) {
          gates.crosses = new RegExp(saved!.source, flags);
          const src = ["class A", "  def a; @a = params[:c]; @b = params[:c]; end", "  def b; system(@a); system(@b); end", "end", ""].join("\n");
          expect(await rbLines(src), flags).toEqual([3, 3]);
        }
      } finally {
        gates.crosses = saved;
      }
    });
    it("inside a def, blocks are still closures both ways", async () => {
      expect(await rbLines(action("cmd = nil", "items.each { |i| cmd = params[:c] }", "system(cmd)"))).toEqual([5]);
      expect(await rbLines(action("cmd = params[:c]", "items.each { |i| system(cmd) }"))).toEqual([4]);
      expect(await rbLines(action("params[:ids].each { |id| system(id) }"))).toEqual([3]);
    });
  });
});

// E1 (spec §6.2): a heredoc's body is DETACHED — the assignment / argument holds only
// the `heredoc_beginning` leaf (a literal type), the body is the next sibling statement.
// Every case has a clean twin, so neither shape can pass vacuously.
describe("ruby heredoc bodies reach the taint walk (E1 detached operands)", () => {
  const rule = (sink: string): Rule => ({
    id: "t.rb-sql", severity: "critical", languages: ["ruby"], message: "m", "inherit-sources": false,
    taint: {
      sources: [{ pattern: "params" }],
      sinks: [{ pattern: sink }],
      sanitizers: [{ pattern: "sanitize_sql($DATA)" }],
    },
  }) as unknown as Rule;
  const lines = async (sink: string, src: string) =>
    (await new RuleEngine(pool).runRules([rule(sink)], new Map(), "app/models/user.rb", "ruby", src, () => {}))
      .map((f) => f.startLine);
  const SQL = "User.find_by_sql($DATA)";
  const action = (...body: string[]) => ["class User < ApplicationRecord", "  def self.run", ...body.map((b) => `    ${b}`), "  end", "end", ""].join("\n");

  it("assignment form: `q = <<~SQL … SQL` then a sink on `q`", async () => {
    expect(await lines(SQL, action("q = <<~SQL", "  select * from users where name = '#{params[:n]}'", "SQL", "User.find_by_sql(q)"))).toEqual([6]);
    // a tainted local interpolated in the body (the tainted-leaf search, not the source search)
    expect(await lines(SQL, action("n = params[:n]", "q = <<~SQL", "  select #{n}", "SQL", "User.find_by_sql(q)"))).toEqual([7]);
    // clean twin: the same shape with nothing tainted in the body
    expect(await lines(SQL, action("q = <<~SQL", "  select * from users where name = '#{name}'", "SQL", "User.find_by_sql(q)"))).toEqual([]);
  });
  it("argument form: `find_by_sql(<<~SQL)` with the body below", async () => {
    expect(await lines(SQL, action("User.find_by_sql(<<~SQL)", "  select * from users where id = #{params[:n]}", "SQL"))).toEqual([3]);
    expect(await lines(SQL, action("User.find_by_sql(<<~SQL)", "  select * from users where id = #{id}", "SQL"))).toEqual([]);
  });
  it("a heredoc without interpolation is clean", async () => {
    expect(await lines(SQL, action("q = <<~SQL", "  select * from users", "SQL", "User.find_by_sql(q)"))).toEqual([]);
    expect(await lines(SQL, action("User.find_by_sql(<<~SQL)", "  select * from users", "SQL"))).toEqual([]);
    // a quoted terminator does not interpolate: `#{params[:n]}` is plain text
    expect(await lines(SQL, action("User.find_by_sql(<<~'SQL')", "  select #{params[:n]}", "SQL"))).toEqual([]);
  });
  it("several heredocs on one line: each beginning resolves to its own body, in order", async () => {
    const src = action("foo(<<~A, <<~B)", "  safe", "A", "  #{params[:n]}", "B");
    expect(await lines("foo($DATA, $Y)", src)).toEqual([]);
    expect(await lines("foo($X, $DATA)", src)).toEqual([3]);
    // and the other way round
    const swapped = action("foo(<<~A, <<~B)", "  #{params[:n]}", "A", "  safe", "B");
    expect(await lines("foo($DATA, $Y)", swapped)).toEqual([3]);
    expect(await lines("foo($X, $DATA)", swapped)).toEqual([]);
  });
  it("statements sharing a line with `;` keep their own bodies (review F1)", async () => {
    // only A tainted: the find_by_sql heredoc (B) is clean
    expect(await lines(SQL, action("x = foo(<<~A); User.find_by_sql(<<~B)", "  #{params[:n]}", "A", "  safe", "B"))).toEqual([]);
    // swapped: B tainted
    expect(await lines(SQL, action("x = foo(<<~A); User.find_by_sql(<<~B)", "  safe", "A", "  #{params[:n]}", "B"))).toEqual([3]);
    // a statement after the sink on the same line
    expect(await lines(SQL, action("User.find_by_sql(<<~A); x = 1", "  #{params[:n]}", "A"))).toEqual([3]);
  });
  it("a heredoc inside an inline block resolves to the body after the enclosing statement", async () => {
    expect(await lines(SQL, action("ids.each { |i| User.find_by_sql(<<~SQL) }", "  select #{params[:n]}", "SQL"))).toEqual([3]);
  });
  it("a sanitizer inside the body, or around the beginning, kills the flow", async () => {
    expect(await lines(SQL, action("User.find_by_sql(<<~SQL)", "  select #{sanitize_sql(params[:n])}", "SQL"))).toEqual([]);
    expect(await lines(SQL, action("q = sanitize_sql(<<~SQL)", "  select #{params[:n]}", "SQL", "User.find_by_sql(q)"))).toEqual([]);
  });
});
