import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import { RuleEngine, collectFileFacts, linkAcrossFiles, type FileFacts, type Rule } from "@scanx-sec/rules-engine";

// DAO / ROUTE / whereRule: same constants as summary.test.ts — duplicated here
// verbatim (tests must be independently runnable).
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

async function factsFor(files: Record<string, string>): Promise<FileFacts[]> {
  const pool = new ParserPool(); const eng = new RuleEngine(pool);
  const out: FileFacts[] = [];
  try {
    for (const [file, src] of Object.entries(files)) {
      const tree = (await pool.parse("javascript", src))!;
      try { out.push(await collectFileFacts(eng, [whereRule], new Map(), file, "javascript", tree.rootNode, () => {})); }
      finally { tree.delete(); }
    }
  } finally { eng.dispose(); pool.dispose(); }
  return out;
}

describe("linkAcrossFiles", () => {
  it("links a route-file source to a dao-file sink with a spliced trace", async () => {
    const facts = await factsFor({ "routes/allocations.js": ROUTE, "data/allocations-dao.js": DAO });
    const fs = linkAcrossFiles([whereRule], facts, () => {});
    expect(fs).toHaveLength(1);
    expect(fs[0]!.file).toBe("data/allocations-dao.js");
    expect(fs[0]!.ruleId).toBe("t.where");
    const notes = fs[0]!.trace!.map((t) => t.note ?? "");
    expect(notes[0]).toBe("source");
    expect(notes.some((n) => n.startsWith("call getByUserIdAndThreshold"))).toBe(true);
    const traceFiles = new Set(fs[0]!.trace!.map((t) => t.file));
    expect(traceFiles).toEqual(new Set(["routes/allocations.js", "data/allocations-dao.js"]));
    expect(fs[0]!.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(fs[0]!.metadata).toEqual({ interprocedural: true }); // pass 2 attribution
  });

  it("is insensitive to duplicate FileFacts for the same file", async () => {
    // A file contributed twice (a caller re-scanning it, a fact list concatenated
    // with itself) must NOT make every name that file defines self-ambiguous.
    // `factsByFile` already de-duplicates by file with first-wins semantics; the
    // name index must be built from the SAME de-duplicated view, or a duplicated
    // file silently loses every link through it.
    const facts = await factsFor({ "routes/allocations.js": ROUTE, "data/allocations-dao.js": DAO });
    const once = linkAcrossFiles([whereRule], facts, () => {});
    const warnings: string[] = [];
    const twice = linkAcrossFiles([whereRule], [...facts, ...facts], (m) => warnings.push(m));
    expect(twice).toHaveLength(1);
    expect(twice).toEqual(once);
    expect(warnings).toEqual([]);
  });

  // Hand-built facts (they are plain data by contract) so one caller can face
  // two candidate summaries that differ ONLY in language.
  const crossLangRule: Rule = {
    id: "t.where", severity: "critical", languages: ["javascript", "python"], message: "m",
    taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "({ $where: $DATA })" }] },
  };
  const callerFacts = (lang: FileFacts["lang"], file: string): FileFacts => ({
    file, lang, summaries: [], importSpecifiers: [],
    seeds: [{
      ruleId: "t.where", calleeName: "run", argIndex: 0, file, line: 1,
      trace: [{ file, line: 1, snippet: "req.query.x", note: "source" }],
    }],
  });
  const summaryFacts = (lang: FileFacts["lang"], file: string): FileFacts => ({
    file, lang, seeds: [], importSpecifiers: [],
    summaries: [{
      ruleId: "t.where", names: ["run"], file, startIndex: 0,
      flows: [{
        paramIndex: 0, kind: "to-sink", sinkContext: "sink", sinkLine: 2, sinkEndLine: 2,
        enclosingFn: "run", steps: [{ file, line: 2, snippet: "v", note: "param v" }],
      }],
    }],
  });

  it("never resolves a caller into another language's summary", () => {
    // The facts carry only NAMES, so a `run` in one language and a `run` in
    // another were indistinguishable to the index and, being unique, linked
    // silently — a cross-language finding that no call could ever perform.
    // The index is keyed by language as well as rule; resolution happens in
    // the CALLER's language, the same language `resolveImport` already uses.
    const crossed = linkAcrossFiles(
      [crossLangRule], [callerFacts("javascript", "app.js"), summaryFacts("python", "dao.py")], () => {},
    );
    expect(crossed).toEqual([]);
    // control: the identical facts within ONE language still link, so the
    // assertion above is about the language split and nothing else
    const same = linkAcrossFiles(
      [crossLangRule], [callerFacts("javascript", "app.js"), summaryFacts("javascript", "dao.js")], () => {},
    );
    expect(same).toHaveLength(1);
    expect(same[0]!.file).toBe("dao.js");
  });

  it("prefers tier-1 narrowing, and fans out only when it fails", async () => {
    const daoB = DAO.replace("this.userId ==", "this.other ==");
    const facts = await factsFor({
      "routes/allocations.js": ROUTE,                    // imports ../data/allocations-dao
      "data/allocations-dao.js": DAO,
      "unrelated/allocations-dao-copy.js": daoB,         // same method name, not imported
    });
    const fs = linkAcrossFiles([whereRule], facts, () => {});
    expect(fs).toHaveLength(1);                          // import tie-break picks data/, not unrelated/
    expect(fs[0]!.file).toBe("data/allocations-dao.js");
    // tier 1 resolved it exactly: no dispatch tag, because nothing was guessed
    expect(fs[0]!.metadata).toEqual({ interprocedural: true });

    // with NOTHING to break the tie, tier 2 links EVERY candidate (the set is
    // within the default cap) and tags each finding with the candidate count
    const noImport = ROUTE.split("\n").slice(1).join("\n"); // drop the require(...)
    const blind = await factsFor({
      "routes/allocations.js": noImport,
      "data/allocations-dao.js": DAO,
      "unrelated/allocations-dao-copy.js": daoB,
    });
    const warnings: string[] = [];
    const fanned = linkAcrossFiles([whereRule], blind, (m) => warnings.push(m));
    expect(fanned).toHaveLength(2);
    expect(new Set(fanned.map((f) => f.file)))
      .toEqual(new Set(["data/allocations-dao.js", "unrelated/allocations-dao-copy.js"]));
    for (const f of fanned) expect(f.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 2 } });
    expect(warnings).toEqual([]);
  });

  // --- tier-2 interface-dispatch fan-out (an interface-typed call whose name
  // has N identical implementations): capped, tagged, and off by request.
  const flowlessFacts = (lang: FileFacts["lang"], file: string): FileFacts => ({
    file, lang, seeds: [], importSpecifiers: [],
    summaries: [{ ruleId: "t.where", names: ["run"], file, startIndex: 0, flows: [] }],
  });
  const impls = (n: number): FileFacts[] =>
    Array.from({ length: n }, (_, i) => summaryFacts("javascript", `impl${i}.js`));

  it("links every candidate when the set is within the cap, and stays silent above it", () => {
    const three = linkAcrossFiles([whereRule], [callerFacts("javascript", "app.js"), ...impls(3)], () => {});
    expect(three).toHaveLength(3);
    expect(new Set(three.map((f) => f.file))).toEqual(new Set(["impl0.js", "impl1.js", "impl2.js"]));
    for (const f of three) expect(f.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 3 } });

    // one candidate too many for the default cap of 3: back to silence
    const warnings: string[] = [];
    const four = [callerFacts("javascript", "app.js"), ...impls(4)];
    expect(linkAcrossFiles([whereRule], four, (m) => warnings.push(m))).toEqual([]);
    expect(linkAcrossFiles([whereRule], four, (m) => warnings.push(m), { fanoutMax: 3 })).toEqual([]);
    expect(warnings).toEqual([]);
    // control: the same facts under a cap that admits them do link
    expect(linkAcrossFiles([whereRule], four, () => {}, { fanoutMax: 4 })).toHaveLength(4);
  });

  it("counts only flow-bearing candidates against the cap (a declaration is not a dispatch target)", () => {
    // The real shape this exists for: an interface DECLARES the method (a
    // bodyless, flow-less summary that still occupies the name index) and three
    // classes implement it. That is a 3-way dispatch; counting the declaration
    // against a cap of 3 would silence it — the WebGoat.NET IDbProvider probe.
    const facts = [
      callerFacts("javascript", "app.js"),
      flowlessFacts("javascript", "IDbProvider.js"),
      ...impls(3),
    ];
    const warnings: string[] = [];
    const fs = linkAcrossFiles([whereRule], facts, (m) => warnings.push(m)); // default cap of 3
    expect(fs).toHaveLength(3);
    expect(new Set(fs.map((f) => f.file))).toEqual(new Set(["impl0.js", "impl1.js", "impl2.js"]));
    // the tag reports the TRUE ambiguity width (4 names matched), even though
    // only 3 of them could dispatch anywhere
    for (const f of fs) expect(f.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 4 } });
    expect(warnings).toEqual([]);
    // control: a FOURTH implementation makes it a genuine 4-way dispatch, which
    // the cap of 3 does silence — the declaration is what is discounted, not the
    // cap itself
    expect(linkAcrossFiles(
      [whereRule],
      [callerFacts("javascript", "app.js"), flowlessFacts("javascript", "IDbProvider.js"), ...impls(4)],
      () => {},
    )).toEqual([]);
  });

  it("fans out over the candidates narrowing survived, not the ones it ruled out", () => {
    // Narrowing that fails to pick ONE still knows something: a candidate in a
    // file the caller demonstrably never imports is evidence against, and tier 2
    // must not throw it away just because it could not finish the job.
    const caller: FileFacts = {
      ...callerFacts("javascript", "app.js"),
      importSpecifiers: ["./impl0", "./impl1"], // impl2.js is never imported
    };
    const fs = linkAcrossFiles([whereRule], [caller, ...impls(3)], () => {});
    expect(fs).toHaveLength(2);
    expect(new Set(fs.map((f) => f.file))).toEqual(new Set(["impl0.js", "impl1.js"]));
    expect(fs.some((f) => f.file === "impl2.js")).toBe(false);
    // ...and the tag counts the set actually linked, not the raw candidates
    for (const f of fs) expect(f.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 2 } });
  });

  it("links nothing on fan-out when linkFanoutMax is 0 (feature disabled)", () => {
    const facts = [callerFacts("javascript", "app.js"), ...impls(2)];
    const warnings: string[] = [];
    // the SAME fixture links under the default cap, so the silence below is the
    // switch and nothing else about these facts
    expect(linkAcrossFiles([whereRule], facts, () => {})).toHaveLength(2);
    expect(linkAcrossFiles([whereRule], facts, (m) => warnings.push(m), { fanoutMax: 0 })).toEqual([]);
    expect(warnings).toEqual([]);
    // control: tier 1 is untouched by the disable switch — a unique name still links
    const one = linkAcrossFiles([whereRule], [callerFacts("javascript", "app.js"), ...impls(1)], () => {}, { fanoutMax: 0 });
    expect(one).toHaveLength(1);
    expect(one[0]!.metadata).toEqual({ interprocedural: true });
  });

  it("fanning out to a flow-less candidate is harmless (it contributes no finding)", () => {
    // The name index deliberately keeps flow-LESS summaries (that is what makes
    // a shared name detectably ambiguous), so fan-out will link some of them.
    // Linking a summary with no flows yields no finding and cannot throw.
    const facts = [
      callerFacts("javascript", "app.js"),
      summaryFacts("javascript", "real.js"),
      flowlessFacts("javascript", "stub.js"),
    ];
    const warnings: string[] = [];
    const fs = linkAcrossFiles([whereRule], facts, (m) => warnings.push(m));
    expect(fs).toHaveLength(1);
    expect(fs[0]!.file).toBe("real.js");
    expect(fs[0]!.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 2 } });
    expect(warnings).toEqual([]);
  });

  it("carries the dispatch tag past the fan-out hop onto findings further down the chain", () => {
    // caller -> run (fan-out over i1/i2) -> deepA / deepB (each unique: an EXACT
    // hop) -> sink. The finding still exists only because of the fan-out, so it
    // must still say so; an exact onward hop cannot launder the guess away.
    const relay = (file: string, onward: string): FileFacts => ({
      file, lang: "javascript", seeds: [], importSpecifiers: [],
      summaries: [{
        ruleId: "t.where", names: ["run"], file, startIndex: 0,
        flows: [{
          paramIndex: 0, kind: "to-call", calleeName: onward, argIndex: 0,
          steps: [{ file, line: 2, snippet: `${onward}(v)`, note: "param v" }],
        }],
      }],
    });
    const deep = (file: string, name: string): FileFacts => ({
      file, lang: "javascript", seeds: [], importSpecifiers: [],
      summaries: [{
        ruleId: "t.where", names: [name], file, startIndex: 0,
        flows: [{
          paramIndex: 0, kind: "to-sink", sinkContext: "sink", sinkLine: 3, sinkEndLine: 3,
          enclosingFn: name, steps: [{ file, line: 3, snippet: "v", note: "param v" }],
        }],
      }],
    });
    const fs = linkAcrossFiles([whereRule], [
      callerFacts("javascript", "app.js"),
      relay("i1.js", "deepA"), relay("i2.js", "deepB"),
      deep("deepA.js", "deepA"), deep("deepB.js", "deepB"),
    ], () => {});
    expect(fs).toHaveLength(2);
    expect(new Set(fs.map((f) => f.file))).toEqual(new Set(["deepA.js", "deepB.js"]));
    for (const f of fs) expect(f.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 2 } });

    // control: the same two-hop chain with NO ambiguity anywhere stays untagged
    const exact = linkAcrossFiles([whereRule], [
      callerFacts("javascript", "app.js"), relay("i1.js", "deepA"), deep("deepA.js", "deepA"),
    ], () => {});
    expect(exact).toHaveLength(1);
    expect(exact[0]!.file).toBe("deepA.js");
    expect(exact[0]!.metadata).toEqual({ interprocedural: true });
  });

  it("skips fan-out when the RAW candidate set is wider than linkRawWidthMax", () => {
    // A common name (`send`, `get`, `run`) in a large repo: one real flow plus a
    // crowd of flow-less same-name functions. The flow-bearing cap alone would
    // admit it (1 <= 3), which links a guess across a very wide ambiguity.
    const crowd = Array.from({ length: 12 }, (_, i) => flowlessFacts("javascript", `stub${i}.js`));
    const facts = [callerFacts("javascript", "app.js"), summaryFacts("javascript", "real.js"), ...crowd];
    expect(linkAcrossFiles([whereRule], facts, () => {}, { rawWidthMax: 12 })).toEqual([]);
    // control: the raw bound switched off, the same facts fan out (width 13)
    const open = linkAcrossFiles([whereRule], facts, () => {}, { rawWidthMax: 0 });
    expect(open).toHaveLength(1);
    expect(open[0]!.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 13 } });
  });

  it("does not fall back to the raw candidates when the caller's resolved imports rule them all out", () => {
    // The caller demonstrably imports something, and none of it defines `run`:
    // linking p.js / q.js anyway would contradict the only evidence we have.
    const util: FileFacts = { file: "util.js", lang: "javascript", seeds: [], importSpecifiers: [], summaries: [] };
    const caller: FileFacts = { ...callerFacts("javascript", "app.js"), importSpecifiers: ["./util"] };
    const fs = linkAcrossFiles([whereRule], [caller, util, summaryFacts("javascript", "p.js"), summaryFacts("javascript", "q.js")], () => {});
    expect(fs).toEqual([]);
    // control: a caller with NO resolved imports keeps the pre-existing blind fan-out
    const blind = linkAcrossFiles(
      [whereRule],
      [callerFacts("javascript", "app.js"), util, summaryFacts("javascript", "p.js"), summaryFacts("javascript", "q.js")],
      () => {},
    );
    expect(blind).toHaveLength(2);
  });

  it("never lets an earlier-arriving fan-out path displace an exact (tier-1) trace", () => {
    // Seed A (a.js) is ambiguous and fans out over real.js / other.js; seed B
    // (b.js) imports ./real and resolves exactly. A comes first in seed order,
    // but the finding at real.js must carry B's exact trace, untagged.
    const a = callerFacts("javascript", "a.js");
    const b: FileFacts = { ...callerFacts("javascript", "b.js"), importSpecifiers: ["./real"] };
    const fs = linkAcrossFiles([whereRule], [a, b, summaryFacts("javascript", "real.js"), summaryFacts("javascript", "other.js")], () => {});
    const real = fs.find((f) => f.file === "real.js");
    expect(real).toBeDefined();
    expect(real!.metadata).toEqual({ interprocedural: true });
    expect(real!.trace![0]!.file).toBe("b.js");
    // the fan-out still reaches the candidate only it can reach
    const other = fs.find((f) => f.file === "other.js");
    expect(other!.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 2 } });
  });

  it("transitive to-call chains reach the sink (fixed point, no cap)", async () => {
    const MID = "function relay(v, cb) { return doQuery(v, cb); }\nmodule.exports = { relay };";
    const END = "function doQuery(v, cb) { const q = { $where: `x == ${v}` }; return find(q, cb); }\nmodule.exports = { doQuery };";
    const TOP = "function h(req) { relay(req.query.id, cb); }";
    const facts = await factsFor({ "a.js": TOP, "b.js": MID, "c.js": END });
    const fs = linkAcrossFiles([whereRule], facts, () => {});
    expect(fs).toHaveLength(1);
    expect(fs[0]!.file).toBe("c.js");
    expect(fs[0]!.trace!.filter((t) => (t.note ?? "").startsWith("call ")).length).toBe(2);
  });

  it("fingerprints a linked sink byte-identically to an intraprocedural finding at the same sink", async () => {
    // The SAME file, the SAME sink node text, the SAME enclosing function —
    // reached interprocedurally in `linkedSrc` and intraprocedurally in
    // `intraSrc`. If the linker's context assembly matched makeFinding's only
    // approximately, these two fingerprints would differ and the CLI dedupe
    // stage would report the sink twice.
    const linkedSrc = [
      "function doQuery(v) { const q = { $where: `x == ${v}` }; return find(q); }",
      "function top(req) { doQuery(req.query.b); }",
    ].join("\n");
    const intraSrc = [
      "function doQuery() { const v = req.query.b; const q = { $where: `x == ${v}` }; return find(q); }",
    ].join("\n");
    const pool = new ParserPool(); const eng = new RuleEngine(pool);
    try {
      const a = await eng.analyzeFile([whereRule], new Map(), "w.js", "javascript", linkedSrc, () => {});
      expect(a.findings).toEqual([]); // nothing intraprocedural here
      const linked = linkAcrossFiles([whereRule], [a.facts], () => {});
      expect(linked).toHaveLength(1);
      const b = await eng.analyzeFile([whereRule], new Map(), "w.js", "javascript", intraSrc, () => {});
      expect(b.findings).toHaveLength(1);
      expect(linked[0]!.fingerprint).toBe(b.findings[0]!.fingerprint);
      // same fingerprint, but the metadata still says which pass found it
      expect(linked[0]!.metadata).toEqual({ interprocedural: true });
      expect(b.findings[0]!.metadata).toEqual({});
      expect(linked[0]!.severity).toBe("critical"); // severity/message/cwe come from the rule
      expect(linked[0]!.message).toBe("m");
      expect(linked[0]!.analyzer).toBe("sast");
      expect(linked[0]!.startLine).toBe(1);
      expect(linked[0]!.endLine).toBe(1);
    } finally { eng.dispose(); pool.dispose(); }
  });

  // --- fixed-point guard: mutual recursion must terminate, not blow the stack
  it("terminates on mutual recursion (visited set closes the cycle)", async () => {
    const A = "function ping(v) { return pong(v); }";
    const B = "function pong(v) { return ping(v); }";
    const TOP = "function h(req) { ping(req.query.id); }";
    const facts = await factsFor({ "t.js": TOP, "p.js": A, "q.js": B });
    const fs = linkAcrossFiles([whereRule], facts, () => {});
    expect(fs).toEqual([]); // no sink anywhere in the cycle, and it does terminate
  });

  it("skips silently when nothing resolves and never throws", () => {
    const orphan: FileFacts = {
      file: "x.js", lang: "javascript", importSpecifiers: [],
      summaries: [],
      seeds: [{ ruleId: "t.where", calleeName: "nowhere", argIndex: 0, trace: [], file: "x.js", line: 1 }],
    };
    const warnings: string[] = [];
    expect(linkAcrossFiles([whereRule], [orphan], (m) => warnings.push(m))).toEqual([]);
    expect(warnings).toEqual([]); // ambiguity / unresolvable names are NORMAL, never warnings
    // a seed whose ruleId has no matching rule is dropped, not thrown on
    const stray: FileFacts = { ...orphan, seeds: [{ ...orphan.seeds[0]!, ruleId: "nope" }] };
    expect(linkAcrossFiles([whereRule], [stray], () => {})).toEqual([]);
  });

  it("does not inline grammar node-type literals in linker.ts (per-language executor invariant)", () => {
    const p = fileURLToPath(new URL("../src/linker.ts", import.meta.url));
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
        expect(src, `linker.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
    // no quoted snake_case grammar node-type literal at all
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
    // no language names or file extensions
    for (const l of ["typescript", "javascript", "python", "tsx", ".ts", ".js", ".py"])
      expect(src.toLowerCase()).not.toContain(`"${l}"`);
  });
});

describe("arity-aware linking (FP tuning R6)", () => {
  const sqlRule: Rule = {
    id: "t.sql", severity: "critical", languages: ["java"], message: "m",
    taint: { sources: [{ pattern: "request.getParameter($X)" }], sinks: [{ pattern: "$S.execute($DATA)" }] },
  };
  async function javaFacts(files: Record<string, string>): Promise<FileFacts[]> {
    const pool = new ParserPool(); const eng = new RuleEngine(pool);
    const out: FileFacts[] = [];
    try {
      for (const [file, src] of Object.entries(files)) {
        const tree = (await pool.parse("java", src))!;
        try { out.push(await collectFileFacts(eng, [sqlRule], new Map(), file, "java", tree.rootNode, () => {})); }
        finally { tree.delete(); }
      }
    } finally { eng.dispose(); pool.dispose(); }
    return out;
  }
  const CALLER = "class C {\n  void h(HttpServletRequest request, Svc s) {\n    String p = request.getParameter(\"p\");\n    s.send(p);\n  }\n}\n";
  const ONE = "class A {\n  void send(String sql) {\n    stmt.execute(sql);\n  }\n}\n";
  const TWO = "class B {\n  void send(String sql, int n) {\n    stmt.execute(sql);\n  }\n}\n";
  const VARARGS = "class D {\n  void send(String... parts) {\n    stmt.execute(parts[0]);\n  }\n}\n";
  it("a one-argument call does not link to a two-parameter same-name method", async () => {
    const fs = linkAcrossFiles([sqlRule], await javaFacts({ "C.java": CALLER, "A.java": ONE, "B.java": TWO }), () => {});
    expect(fs.map((f) => f.file)).toEqual(["A.java"]);
    expect(fs[0]!.metadata).toEqual({ interprocedural: true }); // narrowed to one: an exact link
  });
  it("varargs methods accept any argument count from parameters - 1 up", async () => {
    const fs = linkAcrossFiles([sqlRule], await javaFacts({ "C.java": CALLER, "B.java": TWO, "D.java": VARARGS }), () => {});
    expect(fs.map((f) => f.file)).toEqual(["D.java"]);
  });
  it("a fixed-arity and a varargs overload that both accept the call are both linked (review M9)", async () => {
    const fs = linkAcrossFiles([sqlRule], await javaFacts({ "C.java": CALLER, "A.java": ONE, "D.java": VARARGS, "B.java": TWO }), () => {});
    expect(fs.map((f) => f.file).sort()).toEqual(["A.java", "D.java"]);
    for (const f of fs) expect(f.metadata).toEqual({ interprocedural: true, dispatch: { candidates: 2 } });
  });
  it("a candidate of unknown arity (no paramCount) stays a candidate (review M9)", () => {
    const caller: FileFacts = {
      file: "C.java", lang: "java", summaries: [], importSpecifiers: [],
      seeds: [{ ruleId: "t.sql", calleeName: "send", argIndex: 0, argCount: 1, file: "C.java", line: 1, trace: [{ file: "C.java", line: 1, snippet: "p", note: "source" }] }],
    };
    const callee = (file: string, extra: object): FileFacts => ({
      file, lang: "java", seeds: [], importSpecifiers: [],
      summaries: [{
        ruleId: "t.sql", names: ["send"], file, startIndex: 0, ...extra,
        flows: [{ paramIndex: 0, kind: "to-sink", sinkContext: file, sinkLine: 2, sinkEndLine: 2, enclosingFn: "send", steps: [{ file, line: 2, snippet: "v", note: "param v" }] }],
      }],
    });
    const fs = linkAcrossFiles([sqlRule], [caller, callee("U.java", {}), callee("T.java", { paramCount: 2 })], () => {});
    expect(fs.map((f) => f.file)).toEqual(["U.java"]);
  });
  it("onward calls carry their argument count too", async () => {
    const mid = "class M {\n  void relay(String q) {\n    s.send(q, 1);\n  }\n}\n";
    const caller = "class C {\n  void h(HttpServletRequest request, M m) {\n    m.relay(request.getParameter(\"p\"));\n  }\n}\n";
    const fs = linkAcrossFiles([sqlRule], await javaFacts({ "C.java": caller, "M.java": mid, "A.java": ONE, "B.java": TWO }), () => {});
    expect(fs.map((f) => f.file)).toEqual(["B.java"]);
  });
});

describe("receiver narrowing (FP tuning)", () => {
  const sqlRule: Rule = {
    id: "t.sql", severity: "critical", languages: ["java"], message: "m",
    taint: { sources: [{ pattern: "request.getParameter($X)" }], sinks: [{ pattern: "$S.execute($DATA)" }] },
  };
  async function javaFacts(files: Record<string, string>): Promise<FileFacts[]> {
    const pool = new ParserPool(); const eng = new RuleEngine(pool);
    const out: FileFacts[] = [];
    try {
      for (const [file, src] of Object.entries(files)) {
        const tree = (await pool.parse("java", src))!;
        try { out.push(await collectFileFacts(eng, [sqlRule], new Map(), file, "java", tree.rootNode, () => {})); }
        finally { tree.delete(); }
      }
    } finally { eng.dispose(); pool.dispose(); }
    return out;
  }
  const caller = (call: string, decl = "") =>
    `class H {\n${decl}  void h(HttpServletRequest request) {\n    String r = request.getParameter("r");\n    ${call};\n  }\n}\n`;
  const IB = "class IbComponent {\n  static IbComponent add(String content, int n) {\n    return new IbComponent();\n  }\n}\n";
  const VC = "class VendorContact {\n  static void add(String role, int n) {\n    stmt.execute(role);\n  }\n}\n";
  const link = async (files: Record<string, string>) =>
    linkAcrossFiles([sqlRule], await javaFacts(files), () => {}).map((f) => f.file);
  it("a static call on a class reaches only that class's same-name method", async () => {
    expect(await link({ "H.java": caller("IbComponent.add(r, 1)"), "IbComponent.java": IB, "VendorContact.java": VC })).toEqual([]);
    expect(await link({ "H.java": caller("VendorContact.add(r, 1)"), "IbComponent.java": IB, "VendorContact.java": VC })).toEqual(["VendorContact.java"]);
  });
  it("a field's declared interface type reaches its implementations, not an unrelated class", async () => {
    const svc = "interface Svc {\n  void send(String q);\n}\n";
    const impl = "class SvcImpl implements Svc {\n  public void send(String q) {\n    stmt.execute(q);\n  }\n}\n";
    const other = "class Mailer {\n  void send(String q) {\n    stmt.execute(q);\n  }\n}\n";
    const fs = await link({ "H.java": caller("svc.send(r)", "  private Svc svc;\n"), "Svc.java": svc, "SvcImpl.java": impl, "Mailer.java": other });
    expect(fs).toEqual(["SvcImpl.java"]);
  });
  it("this-calls stay in the class hierarchy; an unknown (library) receiver type narrows nothing", async () => {
    const base = "class Base {\n  void run(String q) {\n    stmt.execute(q);\n  }\n}\n";
    const sub = "class H extends Base {\n  void h(HttpServletRequest request) {\n    this.run(request.getParameter(\"r\"));\n  }\n}\n";
    const other = "class Other {\n  void run(String q) {\n    stmt.execute(q);\n  }\n}\n";
    expect(await link({ "H.java": sub, "Base.java": base, "Other.java": other })).toEqual(["Base.java"]);
    const lib = caller("client.run(r)", "  private LibClient client;\n");
    expect(await link({ "H.java": lib, "Base.java": base })).toEqual(["Base.java"]);
  });
});

describe("ruby cross-file linking (Rails autoload: no require, unique-name index)", () => {
  const rbFileRule: Rule = {
    id: "t.rb-path", severity: "high", languages: ["ruby"], message: "m", "inherit-sources": false,
    taint: { sources: [{ pattern: "params" }], sinks: [{ pattern: "File.open($DATA, ...)" }] },
  } as unknown as Rule;
  const CONTROLLER = [
    "class FilesController < ApplicationController",
    "  def create",
    "    Upload.store(params[:f])",
    "  end",
    "end",
    "",
  ].join("\n");
  const MODEL = [
    "class Upload < ApplicationRecord",
    "  def self.store(path)",
    "    File.open(path)",
    "  end",
    "end",
    "",
  ].join("\n");
  async function rbFacts(files: Record<string, string>): Promise<FileFacts[]> {
    const pool = new ParserPool(); const eng = new RuleEngine(pool);
    const out: FileFacts[] = [];
    try {
      for (const [file, src] of Object.entries(files)) {
        const tree = (await pool.parse("ruby", src))!;
        try { out.push(await collectFileFacts(eng, [rbFileRule], new Map(), file, "ruby", tree.rootNode, () => {})); }
        finally { tree.delete(); }
      }
    } finally { eng.dispose(); pool.dispose(); }
    return out;
  }

  it("links a controller source into a model's class-method sink with a spliced trace", async () => {
    const facts = await rbFacts({ "app/controllers/files_controller.rb": CONTROLLER, "app/models/upload.rb": MODEL });
    const fs = linkAcrossFiles([rbFileRule], facts, () => {});
    expect(fs).toHaveLength(1);
    expect(fs[0]!.file).toBe("app/models/upload.rb");
    expect(fs[0]!.startLine).toBe(3);
    const notes = fs[0]!.trace!.map((t) => t.note ?? "");
    expect(notes[0]).toBe("source");
    expect(notes.some((n) => n.startsWith("call store"))).toBe(true);
    expect(new Set(fs[0]!.trace!.map((t) => t.file)))
      .toEqual(new Set(["app/controllers/files_controller.rb", "app/models/upload.rb"]));
  });

  it("a clean argument does not link", async () => {
    const clean = CONTROLLER.replace("params[:f]", '"tmp/x"');
    const facts = await rbFacts({ "app/controllers/files_controller.rb": clean, "app/models/upload.rb": MODEL });
    expect(linkAcrossFiles([rbFileRule], facts, () => {})).toEqual([]);
  });

  it("follows a 2-hop controller -> model -> private method flow", async () => {
    const model = [
      "class Upload < ApplicationRecord",
      "  def self.store(path)",
      "    write_to(path)",
      "  end",
      "",
      "  private",
      "",
      "  def self.write_to(p)",
      "    File.open(p, \"w\")",
      "  end",
      "end",
      "",
    ].join("\n");
    const facts = await rbFacts({ "app/controllers/files_controller.rb": CONTROLLER, "app/models/upload.rb": model });
    const fs = linkAcrossFiles([rbFileRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["app/models/upload.rb", 9]]);
  });
});

// G7: multi-parameter sink — every tainted parameter links cross-file. summary.ts's
// param-rooted pass used to emit ONE hit per sink node, carrying the paramIndex
// of the FIRST tainted operand it met, and the linker drops every flow whose
// paramIndex != the caller's argIndex, so a caller tainting only the SECOND
// argument linked nothing. The walk now reports every further parameter root of
// a sink's data / a call argument (PropagationHooks.allParamRoots) and the
// summary emits one flow per distinct parameter. Each later-param test keeps its
// FIRST-parameter twin, which was reported before the fix too.
describe("G7: multi-parameter sink links every tainted parameter cross-file", () => {
  async function langFacts(lang: FileFacts["lang"], rule: Rule, files: Record<string, string>): Promise<FileFacts[]> {
    const pool = new ParserPool(); const eng = new RuleEngine(pool);
    const out: FileFacts[] = [];
    try {
      for (const [file, src] of Object.entries(files)) {
        const tree = (await pool.parse(lang, src))!;
        try { out.push(await collectFileFacts(eng, [rule], new Map(), file, lang, tree.rootNode, () => {})); }
        finally { tree.delete(); }
      }
    } finally { eng.dispose(); pool.dispose(); }
    return out;
  }

  const pyRule: Rule = {
    id: "t.py-cmd", severity: "critical", languages: ["python"], message: "m",
    taint: { sources: [{ pattern: "request.args.get($K)" }], sinks: [{ pattern: "os.system($DATA)" }] },
  };
  const PY_LIB = [
    "import os",
    "",
    "def run(a, b):",
    "    os.system(f\"x {a} {b}\")",
    "",
  ].join("\n");
  const pyView = (args: string): string => [
    "from flask import request",
    "from lib import run",
    "",
    "def view():",
    `    run(${args})`,
    "",
  ].join("\n");

  it("python: taint in the FIRST parameter of a two-parameter sink links cross-file (today)", async () => {
    const facts = await langFacts("python", pyRule, { "app.py": pyView("request.args.get(\"x\"), \"safe\""), "lib.py": PY_LIB });
    const fs = linkAcrossFiles([pyRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["lib.py", 4]]);
  });

  it("python: taint in the SECOND parameter of a two-parameter sink links cross-file (G7)", async () => {
    const facts = await langFacts("python", pyRule, { "app.py": pyView("\"safe\", request.args.get(\"x\")"), "lib.py": PY_LIB });
    const fs = linkAcrossFiles([pyRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["lib.py", 4]]);
  });

  const rbRule: Rule = {
    id: "t.rb-cmd", severity: "critical", languages: ["ruby"], message: "m", "inherit-sources": false,
    taint: { sources: [{ pattern: "params" }], sinks: [{ pattern: "system($DATA)" }] },
  } as unknown as Rule;
  const RB_MODEL = [
    "class Runner < ApplicationRecord",
    "  def self.run(a, b)",
    "    system(\"x #{a} #{b}\")",
    "  end",
    "end",
    "",
  ].join("\n");
  const rbController = (args: string): string => [
    "class JobsController < ApplicationController",
    "  def create",
    `    Runner.run(${args})`,
    "  end",
    "end",
    "",
  ].join("\n");

  it("ruby: taint in the FIRST parameter of a two-parameter sink links cross-file (today)", async () => {
    const facts = await langFacts("ruby", rbRule, {
      "app/controllers/jobs_controller.rb": rbController("params[:x], \"safe\""), "app/models/runner.rb": RB_MODEL,
    });
    const fs = linkAcrossFiles([rbRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["app/models/runner.rb", 3]]);
  });

  it("ruby: taint in the SECOND parameter of a two-parameter sink links cross-file (G7)", async () => {
    const facts = await langFacts("ruby", rbRule, {
      "app/controllers/jobs_controller.rb": rbController("\"safe\", params[:x]"), "app/models/runner.rb": RB_MODEL,
    });
    const fs = linkAcrossFiles([rbRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["app/models/runner.rb", 3]]);
  });

  const notes = (f: { trace?: { note?: string }[] }): string[] => (f.trace ?? []).map((t) => t.note ?? "");

  it("both parameters tainted at one call: exactly one finding, traced via the lowest argument", async () => {
    const facts = await langFacts("python", pyRule, {
      "app.py": pyView("request.args.get(\"x\"), request.args.get(\"y\")"), "lib.py": PY_LIB,
    });
    const fs = linkAcrossFiles([pyRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["lib.py", 4]]);
    expect(notes(fs[0]!)).toContain("argument 0 of run");
    expect(notes(fs[0]!)).not.toContain("argument 1 of run");
  });

  it("2-hop: taint entering the intermediate at parameter 1 reaches a later-param sink", async () => {
    const mid = [
      "from lib import run",
      "",
      "def mid(p, q):",
      "    run(\"k\", f\"{p} {q}\")",
      "",
    ].join("\n");
    const app = [
      "from flask import request",
      "from mid import mid",
      "",
      "def view():",
      "    mid(\"safe\", request.args.get(\"x\"))",
      "",
    ].join("\n");
    const facts = await langFacts("python", pyRule, { "app.py": app, "mid.py": mid, "lib.py": PY_LIB });
    const fs = linkAcrossFiles([pyRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["lib.py", 4]]);
    expect(notes(fs[0]!)).toEqual(expect.arrayContaining(["argument 1 of mid", "call mid", "argument 1 of run", "call run"]));
  });

  const PY_LIB3 = [
    "import os",
    "",
    "def run3(a, b, c):",
    "    os.system(f\"x {a} {c}\")",
    "",
  ].join("\n");
  const pyView3 = (args: string): string => pyView(args).replace(/\brun\b/g, "run3");

  it("a sink reading parameters 0 and 2 links when only parameter 2 is tainted", async () => {
    const facts = await langFacts("python", pyRule, {
      "app.py": pyView3("\"s\", \"s\", request.args.get(\"x\")"), "lib.py": PY_LIB3,
    });
    const fs = linkAcrossFiles([pyRule], facts, () => {});
    expect(fs.map((f) => [f.file, f.startLine])).toEqual([["lib.py", 4]]);
  });

  it("a sink reading parameters 0 and 2 stays silent when only the unread parameter 1 is tainted", async () => {
    const facts = await langFacts("python", pyRule, {
      "app.py": pyView3("\"s\", request.args.get(\"x\"), \"s\""), "lib.py": PY_LIB3,
    });
    expect(linkAcrossFiles([pyRule], facts, () => {})).toEqual([]);
  });
});
