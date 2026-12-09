import { describe, it, expect, vi } from "vitest";
import { ParserPool, type LanguageId, type Tree } from "@scanx-sec/parser";
import { RuleEngine, runTaintRule, type Rule, suppressByProject } from "@scanx-sec/rules-engine";

const pool = new ParserPool();
const rule: Rule = {
  id: "ts-no-eval", severity: "high", languages: ["typescript", "javascript"],
  message: "eval() executes arbitrary code", cwe: "CWE-95", pattern: "eval($X)",
};

/**
 * Instruments every Tree the underlying pool hands back so tests can observe
 * `.delete()` calls without mocking RuleEngine itself. Real ParserPool.parse
 * runs underneath; we just wrap the returned Tree's `delete` method with a
 * counter before handing it to the caller.
 */
class SpyParserPool extends ParserPool {
  records: { source: string; tree: Tree; deleteCalls: number }[] = [];
  override async parse(lang: LanguageId, source: string): Promise<Tree | null> {
    const tree = await super.parse(lang, source);
    if (tree) {
      const record = { source, tree, deleteCalls: 0 };
      const originalDelete = tree.delete.bind(tree);
      tree.delete = () => {
        record.deleteCalls += 1;
        originalDelete();
      };
      this.records.push(record);
    }
    return tree;
  }
}

/** Counts, per (parsed) source text, how many times the pool actually parsed it. */
class CountingPool extends SpyParserPool {
  parseCountFor(source: string): number {
    return this.records.filter((r) => r.source === source).length;
  }
}

describe("RuleEngine pattern rules", () => {
  it("produces findings with location, metadata and stable fingerprints", async () => {
    const eng = new RuleEngine(pool);
    const src = "function f() {\n  eval(payload);\n}\neval(top);\n";
    const fs = await eng.runRules([rule], new Map(), "src/a.ts", "typescript", src, () => {});
    expect(fs).toHaveLength(2);
    expect(fs[0].ruleId).toBe("ts-no-eval");
    expect(fs[0].analyzer).toBe("sast");
    expect(fs[0].startLine).toBe(2);
    expect(fs[0].fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(fs[0].fingerprint).not.toBe(fs[1].fingerprint); // different enclosing functions
  });
  it("skips inapplicable languages and warns once for uncompilable patterns", async () => {
    const eng = new RuleEngine(pool);
    const warns: string[] = [];
    const bad: Rule = { ...rule, id: "bad.pattern", pattern: "def nope(:" };
    const fs = await eng.runRules(
      [bad, { ...rule, id: "py-only", languages: ["python"] }],
      new Map(), "a.ts", "typescript", "eval(x);", (m) => warns.push(m));
    expect(fs).toHaveLength(0);
    expect(warns.filter((w) => w.includes("bad.pattern"))).toHaveLength(1);
  });
  it("warns once per engine lifetime, not once per runRules call", async () => {
    const eng = new RuleEngine(pool);
    const warns: string[] = [];
    const bad: Rule = { ...rule, id: "bad.pattern", pattern: "def nope(:" };
    await eng.runRules([bad], new Map(), "a.ts", "typescript", "eval(x);", (m) => warns.push(m));
    await eng.runRules([bad], new Map(), "b.ts", "typescript", "eval(y);", (m) => warns.push(m));
    expect(warns.filter((w) => w.includes("bad.pattern"))).toHaveLength(1);
  });

  // A rule may carry BOTH a `pattern` and a `taint` block. The pattern branch
  // reports the findings; the taint block still contributes interprocedural
  // FACTS. When analyzeFile folded fact collection into its rule loop, the
  // pattern branch's "pattern did not compile" early exit skipped the taint
  // branch with it, silently dropping those facts (the separate
  // collectFileFacts pass had kept them). A pattern failure must skip pattern
  // MATCHING and nothing else.
  it("an uncompilable pattern does not suppress the same rule's taint facts", async () => {
    const eng = new RuleEngine(pool);
    const warns: string[] = [];
    const hybrid: Rule = {
      id: "hybrid.broken-pattern", severity: "high", languages: ["javascript"], message: "m",
      pattern: "def nope(:", // does not parse as javascript
      taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "exec($DATA)" }] },
    };
    const src = "function handler(req) {\n  helper(req.query.cmd);\n}\nfunction helper(v) { exec(v); }\n";
    const res = await eng.analyzeFile([hybrid], new Map(), "a.js", "javascript", src, (m) => warns.push(m));
    // the pattern failure is still reported, exactly once
    expect(warns.filter((w) => w.includes("hybrid.broken-pattern"))).toHaveLength(1);
    // ... and the taint block still contributes both halves of the flow
    expect(res.facts.seeds.some((s) => s.calleeName === "helper")).toBe(true);
    expect(res.facts.summaries.some((s) => s.flows.some((f) => f.kind === "to-sink"))).toBe(true);
    eng.dispose();
  });

  // runTaintRule is the exported standalone findings-only entry point and the
  // canonical home of the accepted-imprecision list. analyzeFile drives the
  // unified driver instead, so without this the two could only be asserted
  // equal by inspection.
  it("runTaintRule returns exactly the taint findings analyzeFile produces", async () => {
    const eng = new RuleEngine(pool);
    const taintRule: Rule = {
      id: "t.cmd", severity: "high", languages: ["javascript"], message: "m",
      taint: {
        sources: [{ pattern: "req.query.$X" }],
        sinks: [{ pattern: "exec($DATA)" }],
        sanitizers: [{ pattern: "esc($DATA)" }],
      },
    };
    const src = [
      "function a(req) { exec(req.query.one); }",
      "function b(req) { const v = req.query.two; exec(`ls ${v}`); }",
      "function c(req) { exec(esc(req.query.three)); }", // sanitized: no finding
      "function d(req) { const { four } = req.query; exec(four); }",
    ].join("\n");
    const tree = (await pool.parse("javascript", src))!;
    let direct;
    try {
      direct = await runTaintRule(eng, taintRule, new Map(), "a.js", "javascript", tree.rootNode, () => {});
    } finally { tree.delete(); }
    const viaAnalyze = await eng.analyzeFile([taintRule], new Map(), "a.js", "javascript", src, () => {});
    expect(direct).toHaveLength(3); // the sanitized one is not reported
    expect(direct).toEqual(viaAnalyze.findings);
    eng.dispose();
  });

  it("fingerprints the same logical match identically across whitespace/line-break reformatting (I2, spec §5.1)", async () => {
    const eng = new RuleEngine(pool);
    const tight = "function f() { eval(payload); }\n";
    const reflowed = "function f() {\n  eval(\n    payload\n  );\n}\n";
    const [f1] = await eng.runRules([rule], new Map(), "a.ts", "typescript", tight, () => {});
    const [f2] = await eng.runRules([rule], new Map(), "a.ts", "typescript", reflowed, () => {});
    expect(f1.fingerprint).toBe(f2.fingerprint);
  });
});

describe("RuleEngine releases per-file syntax trees", () => {
  it("deletes the parsed file tree exactly once, but never the cached pattern tree", async () => {
    const spyPool = new SpyParserPool();
    const eng = new RuleEngine(spyPool);
    const src = "eval(payload);\n";
    await eng.runRules([rule], new Map(), "src/a.ts", "typescript", src, () => {});

    const fileRecord = spyPool.records.find((r) => r.source === src);
    expect(fileRecord).toBeDefined();
    expect(fileRecord!.deleteCalls).toBe(1);

    // The pattern's tree is parsed from sentinel-substituted pattern text (not
    // the file source) and is cached by RuleEngine.compiled(); it must survive
    // this call, unlike the per-file tree.
    const patternRecord = spyPool.records.find((r) => r.source !== src);
    expect(patternRecord).toBeDefined();
    expect(patternRecord!.deleteCalls).toBe(0);
  });

  it("still deletes the file tree when a rule pattern fails to compile", async () => {
    const spyPool = new SpyParserPool();
    const eng = new RuleEngine(spyPool);
    const bad: Rule = { ...rule, id: "bad.pattern", pattern: "def nope(:" };
    const src = "eval(x);\n";
    await eng.runRules([bad], new Map(), "a.ts", "typescript", src, () => {});

    const fileRecord = spyPool.records.find((r) => r.source === src);
    expect(fileRecord).toBeDefined();
    expect(fileRecord!.deleteCalls).toBe(1);
  });

  it("dispose() deletes every cached pattern tree, and is idempotent (I4)", async () => {
    const spyPool = new SpyParserPool();
    const eng = new RuleEngine(spyPool);
    const src = "eval(payload);\n";
    await eng.runRules([rule], new Map(), "src/a.ts", "typescript", src, () => {});

    const patternRecord = spyPool.records.find((r) => r.source !== src);
    expect(patternRecord).toBeDefined();
    expect(patternRecord!.deleteCalls).toBe(0);

    eng.dispose();
    expect(patternRecord!.deleteCalls).toBe(1);

    eng.dispose(); // cache is cleared after the first call — nothing left to double-delete
    expect(patternRecord!.deleteCalls).toBe(1);
  });

  it("still deletes the file tree, and still propagates, when rule evaluation throws", async () => {
    const spyPool = new SpyParserPool();
    const eng = new RuleEngine(spyPool);
    const src = "eval(x);\n";
    const spy = vi.spyOn(RuleEngine.prototype, "makeFinding").mockImplementation(() => {
      throw new Error("boom");
    });
    try {
      await expect(
        eng.runRules([rule], new Map(), "a.ts", "typescript", src, () => {}),
      ).rejects.toThrow("boom");
    } finally {
      spy.mockRestore();
    }

    const fileRecord = spyPool.records.find((r) => r.source === src);
    expect(fileRecord).toBeDefined();
    expect(fileRecord!.deleteCalls).toBe(1);
  });

  it("concurrent cold-cache compiles of the same pattern hit the parser once", async () => {
    const pool = new CountingPool();
    const eng = new RuleEngine(pool);
    const [a, b] = await Promise.all([eng.compiled("typescript", "eval($X)"), eng.compiled("typescript", "eval($X)")]);
    expect(a).toBe(b);
    expect(pool.parseCountFor("eval(__SCANX_MV_X__)")).toBe(1);
    eng.dispose();
    pool.dispose();
  });
});

describe("pattern-either (Plan 8 Task 1)", () => {
  const md5Rule: Rule = {
    id: "t.md5-either", severity: "medium", languages: ["javascript"], message: "m",
    "pattern-either": [{ pattern: "md5($X)" }, { pattern: 'crypto.createHash("md5")' }],
  };
  const run = (r: Rule, src: string) => new RuleEngine(pool).runRules([r], new Map(), "a.js", "javascript", src, () => {});

  it("reports every node any entry matches", async () => {
    const fs = await run(md5Rule, 'md5(x);\ncrypto.createHash("md5");\ncrypto.createHash("sha256");\n');
    expect(fs.map((f) => f.startLine).sort()).toEqual([1, 2]);
  });

  it("reports a node matched by several entries ONCE", async () => {
    const overlap: Rule = { ...md5Rule, "pattern-either": [{ pattern: "md5($X)" }, { pattern: "md5(x)" }] };
    expect(await run(overlap, "md5(x);\n")).toHaveLength(1);
  });

  it("applies an entry's own pattern-not to that entry only, and rule-level constraints to all", async () => {
    const r: Rule = {
      ...md5Rule,
      "pattern-either": [{ pattern: "md5($X)", "pattern-not": "md5(safe)" }, { pattern: "hash($X)" }],
      constraints: [{ metavar: "X", matches: "^(x|safe)$" }],
    };
    const fs = await run(r, "md5(safe);\nmd5(x);\nhash(safe);\nhash(other);\n");
    expect(fs.map((f) => f.startLine).sort()).toEqual([2, 3]);
  });

  it("an entry that parses in ANOTHER of the rule's languages is language-specific: skipped silently (Plan 8 Task 6)", async () => {
    const r: Rule = {
      id: "t.cred", severity: "high", languages: ["typescript", "javascript"], message: "m",
      "pattern-either": [{ pattern: "const $N = $V" }, { pattern: "const $N: $T = $V" }],
    };
    const warnings: string[] = [];
    const fs = await new RuleEngine(pool).runRules([r], new Map(), "a.js", "javascript", "const a = 1;\n", (w) => warnings.push(w));
    expect(fs).toHaveLength(1);
    expect(warnings).toEqual([]);
  });

  it("a sink clause its constraints reject does not claim the node from a later clause (Plan 8 Task 6)", async () => {
    const r: Rule = {
      id: "t.role", severity: "high", languages: ["javascript"], message: "m",
      taint: {
        sources: [{ pattern: "req.query.$X" }],
        sinks: [{ pattern: "$O.$S($DATA)" }, { pattern: "a.setNick($DATA)" }],
      },
      constraints: [{ metavar: "S", matches: "^setRole$" }],
    };
    const fs = await new RuleEngine(pool).runRules([r], new Map(), "a.js", "javascript",
      "function f(req, a) { a.setNick(req.query.n); a.setRole(req.query.r); a.other(req.query.o); }\n", () => {});
    expect(fs).toHaveLength(2);
  });

  it("an entry that parses in NONE of the rule's languages still warns", async () => {
    const r: Rule = {
      id: "t.bad", severity: "high", languages: ["javascript"], message: "m",
      "pattern-either": [{ pattern: "const $N = $V" }, { pattern: "const $N: $T = $V" }],
    };
    const warnings: string[] = [];
    await new RuleEngine(pool).runRules([r], new Map(), "a.js", "javascript", "const a = 1;\n", (w) => warnings.push(w));
    expect(warnings).toHaveLength(1);
  });
});

describe("context operators: pattern-(not-)inside, function-(not-)contains (Plan 9 Task 1)", () => {
  const run = (r: Rule, file: string, lang: string, src: string, warn: (w: string) => void = () => {}) =>
    new RuleEngine(pool).runRules([r], new Map(), file, lang as never, src, warn);

  it("go: function-not-contains silences a read in a function that bounds the body", async () => {
    const base: Rule = { id: "t.read", severity: "medium", languages: ["go"], message: "m", pattern: "io.ReadAll($B)" };
    const src = [
      "package p",
      "func bounded(w http.ResponseWriter, r *http.Request) {",
      "\tr.Body = http.MaxBytesReader(w, r.Body, 1<<20)",
      "\tio.ReadAll(r.Body)",
      "}",
      "func unbounded(r *http.Request) {",
      "\tio.ReadAll(r.Body)",
      "}",
    ].join("\n");
    expect(await run(base, "a.go", "go", src)).toHaveLength(2);
    const r = { ...base, "function-not-contains": ["http.MaxBytesReader(...)"] } as Rule;
    expect((await run(r, "a.go", "go", src)).map((f) => f.startLine)).toEqual([7]);
  });

  it("csharp: pattern-not-inside a development-only branch (braced and unbraced)", async () => {
    const r = {
      id: "t.dev", severity: "low", languages: ["csharp"], message: "m",
      pattern: "$APP.UseDeveloperExceptionPage()",
      "pattern-not-inside": ["if ($E.IsDevelopment()) { ...; }", "if ($E.IsDevelopment()) $S;"],
    } as Rule;
    const src = [
      "class S { void C(IApplicationBuilder app, IWebHostEnvironment env) {",
      "  if (env.IsDevelopment()) { app.UseDeveloperExceptionPage(); }",
      "  if (env.IsDevelopment()) app.UseDeveloperExceptionPage();",
      "  app.UseDeveloperExceptionPage();",
      "} }",
    ].join("\n");
    expect((await run(r, "a.cs", "csharp", src)).map((f) => f.startLine)).toEqual([4]);
  });

  it("javascript: pattern-inside requires the enclosing construct", async () => {
    const r = {
      id: "t.try", severity: "low", languages: ["javascript"], message: "m",
      pattern: "eval($X)", "pattern-inside": ["try { ...; } catch ($E) { ...; }"],
    } as Rule;
    const src = "function f(a, b) {\n  try { eval(a); } catch (e) { log(e); }\n  eval(b);\n}\n";
    expect((await run(r, "a.js", "javascript", src)).map((f) => f.startLine)).toEqual([2]);
  });

  // Task 8a P3 follow-up: context operators match through omittable children too —
  // a block-less `File.open($P)` encloses the eval inside `File.open(p) do ... end`.
  it("ruby: pattern-(not-)inside a block-less call pattern encloses code in that call's block", async () => {
    const src = "def f\n  File.open(p) do |f|\n    eval(f)\n  end\n  eval(z)\nend\n";
    const base = { id: "t.rb-ctx", severity: "low", languages: ["ruby"], message: "m", pattern: "eval($X)" };
    const notIn = { ...base, "pattern-not-inside": ["File.open($P)"] } as Rule;
    expect((await run(notIn, "a.rb", "ruby", src)).map((f) => f.startLine)).toEqual([5]);
    const inside = { ...base, "pattern-inside": ["File.open($P)"] } as Rule;
    expect((await run(inside, "a.rb", "ruby", src)).map((f) => f.startLine)).toEqual([3]);
  });
  it("ruby: an ellipsis-only argument pattern reports a block-only call through the engine", async () => {
    const r = { id: "t.rb-thread", severity: "low", languages: ["ruby"], message: "m", pattern: "Thread.new(...)" } as Rule;
    const src = "def f\n  Thread.new { work }\n  Thread.new(a) do\n  end\n  Thread.start { work }\nend\n";
    expect((await run(r, "a.rb", "ruby", src)).map((f) => f.startLine)).toEqual([2, 3]);
  });

  it("function-contains: the rule's constraints restrict what the contained pattern binds (Plan 13 review C1)", async () => {
    const r = {
      id: "t.fc", severity: "low", languages: ["javascript"], message: "m",
      pattern: "sink($E)", "function-contains": ["const $E = $R.get()"],
      constraints: [{ metavar: "R", matches: "^repo$" }],
    } as Rule;
    const src = "function a() {\n  const x = repo.get();\n  sink(x);\n}\nfunction b() {\n  const y = other.get();\n  sink(y);\n}\n";
    expect((await run(r, "a.js", "javascript", src)).map((f) => f.startLine)).toEqual([3]);
  });

  it("pattern-inside: the rule's constraints also restrict metavariables bound only by the enclosing pattern (Plan 12)", async () => {
    const r = {
      id: "t.ma", severity: "low", languages: ["java"], message: "m",
      pattern: "$R.save($P)", "pattern-inside": ["@... $RT $M(@... @RequestBody @... $T $P) { ... }"],
      constraints: [{ metavar: "T", matches: "^(?!.*Dto$)" }],
    } as Rule;
    const src = [
      "class C {",
      "  @PostMapping(\"/a\") User a(@RequestBody User u) { return repo.save(u); }",
      "  @PostMapping(\"/b\") User b(@RequestBody UserDto d) { return repo.save(d); }",
      "}",
    ].join("\n");
    expect((await run(r, "A.java", "java", src)).map((f) => f.startLine)).toEqual([2]);
  });

  it("python: function-contains carries the outer match's metavariables (same $P)", async () => {
    const r = {
      id: "t.toctou", severity: "low", languages: ["python"], message: "m",
      pattern: "open($P, ...)", "function-contains": ["os.path.exists($P)"],
    } as Rule;
    const src = [
      "def a(p):",
      "    if os.path.exists(p):",
      "        return open(p)",
      "def b(p, q):",
      "    if os.path.exists(p):",
      "        return open(q)",
      "def c(p):",
      "    return open(p)",
    ].join("\n");
    expect((await run(r, "a.py", "python", src)).map((f) => f.startLine)).toEqual([3]);
  });

  it("a pattern-either entry carries its own context operators", async () => {
    const r = {
      id: "t.entry", severity: "low", languages: ["javascript"], message: "m",
      "pattern-either": [
        { pattern: "jwt.decode($T)", "function-not-contains": ["jwt.verify(...)"] },
        { pattern: "unsafeDecode($T)" },
      ],
    } as Rule;
    const src = "function a(t) { jwt.verify(t, k); return jwt.decode(t); }\nfunction b(t) { return jwt.decode(t); }\nfunction c(t) { return unsafeDecode(t); }\n";
    expect((await run(r, "a.js", "javascript", src)).map((f) => f.startLine)).toEqual([2, 3]);
  });

  it("taint sinks are filtered by the rule's context operators too", async () => {
    const r = {
      id: "t.taint", severity: "high", languages: ["javascript"], message: "m",
      taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "eval($DATA)" }] },
      "function-not-contains": ["assertSafe($DATA)"],
    } as Rule;
    const src = "function a(req) { const x = req.query.x; assertSafe(x); eval(x); }\nfunction b(req) { const y = req.query.y; eval(y); }\n";
    expect((await run(r, "a.js", "javascript", src)).map((f) => f.startLine)).toEqual([2]);
  });

  it("a taint sink entry's own context operators filter that sink alone (depth phase 3 fix pass)", async () => {
    const r = {
      id: "t.clause", severity: "high", languages: ["javascript"], message: "m",
      taint: {
        sources: [{ pattern: "req.query.$X" }],
        sinks: [{ pattern: "eval($DATA)", "function-not-contains": ["assertSafe($DATA)"] }, { pattern: "run($DATA)" }],
      },
    } as Rule;
    const src = "function a(req) { const x = req.query.x; assertSafe(x); eval(x); run(x); }\nfunction b(req) { const y = req.query.y; eval(y); }\n";
    expect((await run(r, "a.js", "javascript", src)).map((f) => f.startLine)).toEqual([1, 2]);
  });

  it("a sink entry vetoed by its own context leaves the node to a later sink entry", async () => {
    const r = {
      id: "t.clause2", severity: "high", languages: ["javascript"], message: "m",
      taint: {
        sources: [{ pattern: "req.query.$X" }],
        sinks: [{ pattern: "$F($DATA)", "file-contains": ["never()"] }, { pattern: "eval($DATA)" }],
      },
    } as Rule;
    expect((await run(r, "a.js", "javascript", "function a(req) { eval(req.query.x); }\n")).map((f) => f.startLine)).toEqual([1]);
  });

  it("file-contains / file-not-contains look at the whole file, with the match's captures bound", async () => {
    const r = {
      id: "t.file", severity: "high", languages: ["javascript"], message: "m",
      taint: {
        sources: [{ pattern: "req.query.$X" }],
        sinks: [{ pattern: "$FN($DATA)", "file-contains": ["import { ..., $FN, ... } from 'fs'"], "file-not-contains": ["function $FN(...) { ... }"] }],
      },
      constraints: [{ metavar: "FN", matches: "^(readFile|unlink)$" }],
    } as Rule;
    const imported = "import { readFile, unlink } from 'fs';\nfunction a(req) { readFile(req.query.x); }\n";
    const local = "import { readFile } from 'fs';\nfunction unlink(p) {}\nfunction a(req) { unlink(req.query.x); readFile(req.query.y); }\n";
    const none = "function a(req) { readFile(req.query.x); }\n";
    expect((await run(r, "a.js", "javascript", imported)).map((f) => f.startLine)).toEqual([2]);
    expect((await run(r, "a.js", "javascript", local)).map((f) => f.snippet ?? f.startLine)).toHaveLength(1);
    expect(await run(r, "a.js", "javascript", none)).toHaveLength(0);
  });

  it("file-contains on a bare-call entry stays linear on a large bundled file (depth phase 4 perf)", async () => {
    const r = {
      id: "t.fileperf", severity: "high", languages: ["javascript"], message: "m",
      "pattern-either": [{ pattern: "$F($X)", "file-contains": ["const $F = require('md5')"] }],
    } as Rule;
    const calls = Array.from({ length: 20000 }, (_, i) => `f${i % 400}(v${i});`).join("\n");
    const started = Date.now();
    expect(await run(r, "bundle.js", "javascript", calls + "\n")).toHaveLength(0);
    expect(Date.now() - started).toBeLessThan(4000);
    const withImport = "const md5 = require('md5');\n" + calls + "\nmd5(token);\n";
    const again = Date.now();
    expect((await run(r, "bundle.js", "javascript", withImport)).map((f) => f.startLine)).toEqual([20002]);
    expect(Date.now() - again).toBeLessThan(8000);
  }, 60000);
});

describe("route rules and project-level suppression (Plan 9 Task 3)", () => {
  const engine = () => new RuleEngine(pool);
  const EXPRESS = [
    "app.post('/transfer', requireAuth, (req, res) => { res.send(1); });",
    "app.post('/profile', (req, res) => { res.send(1); });",
    "app.post('/login', (req, res) => { res.send(1); });",
    "app.get('/items', (req, res) => { res.send(1); });",
  ].join("\n");

  it("requires-guard / methods / path-not-matches select unguarded state-changing routes", async () => {
    const r = {
      id: "t.authz", severity: "medium", languages: ["javascript"], message: "m",
      route: { methods: ["POST", "PUT", "PATCH", "DELETE"], "requires-guard": "auth|login_required", "path-not-matches": "login|register" },
    } as Rule;
    expect((await engine().runRules([r], new Map(), "a.js", "javascript", EXPRESS, () => {})).map((f) => f.startLine)).toEqual([2]);
  });

  it("handler-contains / handler-not-contains inspect the handler, with the rule's constraints", async () => {
    const r = {
      id: "t.enum", severity: "low", languages: ["javascript"], message: "m",
      route: { "path-matches": "login", "handler-contains": ["$R.send($MSG)"], "handler-not-contains": ["req.session.regenerate(...)"] },
      constraints: [{ metavar: "MSG", matches: "not found" }],
    } as Rule;
    const src = [
      "app.post('/login', (req, res) => { res.send('user not found'); });",
      "app.post('/login2', (req, res) => { res.send('bad credentials'); });",
      "app.post('/login3', (req, res) => { req.session.regenerate(() => {}); res.send('user not found'); });",
    ].join("\n");
    expect((await engine().runRules([r], new Map(), "a.js", "javascript", src, () => {})).map((f) => f.startLine)).toEqual([1]);
  });

  it("forbids-guard reports a route that carries the named guard", async () => {
    const r = {
      id: "t.forbid", severity: "low", languages: ["javascript"], message: "m",
      route: { "forbids-guard": "^requireAuth$" },
    } as Rule;
    expect((await engine().runRules([r], new Map(), "a.js", "javascript", EXPRESS, () => {})).map((f) => f.startLine)).toEqual([1]);
  });

  it("unless-project-contains marks the file's facts, and suppression drops the rule's findings project-wide", async () => {
    const r = {
      id: "t.csrf", severity: "medium", languages: ["javascript"], message: "m",
      route: { methods: ["POST"], "requires-guard": "csrf" },
      "unless-project-contains": ["$APP.use(csrf(...))"],
    } as Rule;
    const a = await engine().analyzeFile([r], new Map(), "routes.js", "javascript", EXPRESS, () => {});
    const b = await engine().analyzeFile([r], new Map(), "app.js", "javascript", "app.use(csrf({ cookie: true }));\n", () => {});
    expect(a.findings).toHaveLength(3);
    expect(a.facts.projectMarks ?? []).toEqual([]);
    expect(b.facts.projectMarks).toEqual(["t.csrf"]);
    expect(suppressByProject([...a.findings, ...b.findings], [a.facts, b.facts])).toEqual([]);
    expect(suppressByProject(a.findings, [a.facts])).toHaveLength(3);
  });
});

describe("route rules: final-review fixes (Plan 9)", () => {
  it("C1: unless-project-contains honours the rule's constraints", async () => {
    const r = {
      id: "t.authz", severity: "medium", languages: ["javascript"], message: "m",
      route: { methods: ["POST"], "requires-guard": "auth" },
      "unless-project-contains": ["$APP.use($G)"],
      constraints: [{ metavar: "G", matches: "^requireAuth$" }],
    } as Rule;
    const plain = await new RuleEngine(pool).analyzeFile([r], new Map(), "a.js", "javascript", "app.use(express.json());\n", () => {});
    const guarded = await new RuleEngine(pool).analyzeFile([r], new Map(), "b.js", "javascript", "app.use(requireAuth);\n", () => {});
    expect(plain.facts.projectMarks ?? []).toEqual([]);
    expect(guarded.facts.projectMarks).toEqual(["t.authz"]);
  });

  it("I1: a route finding's fingerprint survives an edit to its handler body, and it spans one line", async () => {
    const r = { id: "t.authz", severity: "medium", languages: ["python"], message: "m", route: { methods: ["POST"] } } as Rule;
    const a = "@app.route('/t', methods=['POST'])\ndef t():\n    return 1\n";
    const b = "@app.route('/t', methods=['POST'])\ndef t():\n    log()\n    return 1\n";
    const fa = await new RuleEngine(pool).runRules([r], new Map(), "a.py", "python", a, () => {});
    const fb = await new RuleEngine(pool).runRules([r], new Map(), "a.py", "python", b, () => {});
    expect(fa).toHaveLength(1);
    expect(fb[0]!.fingerprint).toBe(fa[0]!.fingerprint);
    expect(fa[0]!.endLine).toBe(fa[0]!.startLine);
  });

  it("I4: an any-method route is a read for a methods filter (not state-changing)", async () => {
    const src = 'package main\nfunc main() {\n	http.HandleFunc("/", index)\n	http.HandleFunc("/admin/stats", stats)\n}\n';
    const write = { id: "t.w", severity: "medium", languages: ["go"], message: "m", route: { methods: ["POST", "PUT", "PATCH", "DELETE"] } } as Rule;
    const read = { id: "t.r", severity: "low", languages: ["go"], message: "m", route: { methods: ["GET"], "path-matches": "admin" } } as Rule;
    expect(await new RuleEngine(pool).runRules([write], new Map(), "a.go", "go", src, () => {})).toEqual([]);
    expect((await new RuleEngine(pool).runRules([read], new Map(), "a.go", "go", src, () => {})).map((f) => f.startLine)).toEqual([4]);
  });
});

describe("route rules: frameworks filter (Plan 9 Task 3)", () => {
  it("frameworks limits a route rule to the listed route specs", async () => {
    const src = "@app.route('/t', methods=['POST'])\ndef t():\n    return 1\n\n@require_POST\ndef d(request):\n    return 1\n";
    const r = {
      id: "t.fw", severity: "low", languages: ["python"], message: "m",
      route: { methods: ["POST"], frameworks: ["flask"] },
    } as Rule;
    expect((await new RuleEngine(pool).runRules([r], new Map(), "a.py", "python", src, () => {})).map((f) => f.startLine)).toEqual([2]);
  });
});

describe("root-cause groups on findings", () => {
  const rule = (by: "project" | "file") => ({
    id: "t.authz", severity: "medium", languages: ["javascript"], message: "m",
    route: { methods: ["POST"] }, group: { by, title: "No global guard" },
  }) as Rule;
  const run = (r: Rule, file: string) => new RuleEngine(pool).runRules([r], new Map(), file, "javascript", "app.post('/x', h);\n", () => {});
  it("by: project — the same key in every file; by: file — one key per file", async () => {
    const [a] = await run(rule("project"), "a.js");
    const [b] = await run(rule("project"), "b.js");
    expect(a!.group).toEqual({ key: b!.group!.key, title: "No global guard", by: "project" });
    const [fa] = await run(rule("file"), "a.js");
    const [fb] = await run(rule("file"), "b.js");
    expect(fa!.group!.key).not.toBe(fb!.group!.key);
  });
  it("does not change the fingerprint", async () => {
    const [grouped] = await run(rule("project"), "a.js");
    const { group: _g, ...plainRule } = rule("project");
    const [plain] = await run(plainRule as Rule, "a.js");
    expect(grouped!.fingerprint).toBe(plain!.fingerprint);
    expect(plain!.group).toBeUndefined();
  });
});

describe("no-hardcoding ratchet (runner.ts)", () => {
  it("quotes no grammar node type, Ruby's single-word ones included (spec §9.3)", async () => {
    const { readFile } = await import("node:fs/promises");
    const src = await readFile(new URL("../src/runner.ts", import.meta.url), "utf8");
    // catch-all: no quoted snake_case grammar node-type literal at all
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
    // Ruby node types are mostly single words, which the catch-all cannot see
    for (const t of [
      "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
      "hash", "string", "constant", "regex", "heredoc_beginning", "element_reference",
    ]) {
      for (const q of ['"', "'", "`"])
        expect(src, `runner.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
    }
  });
});
