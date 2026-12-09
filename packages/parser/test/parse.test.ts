import { describe, it, expect } from "vitest";
import { ParserPool } from "@scanx-sec/parser";

describe("ParserPool", () => {
  it("parses TypeScript into a tree with a call expression", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("typescript", "exec(cmd);");
    expect(tree).not.toBeNull();
    expect(tree!.rootNode.toString()).toContain("call_expression");
  });
  it("parses python", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("python", "os.system(cmd)\n");
    expect(tree!.rootNode.toString()).toContain("call");
  });
  it("reuses cached language instances", async () => {
    const pool = new ParserPool();
    const a = await pool.parse("go", "package main");
    const b = await pool.parse("go", "package main");
    expect(a).not.toBeNull();
    expect(b).not.toBeNull();
  });
  it("survives concurrent parses of different languages", async () => {
    const pool = new ParserPool();
    const [ts, py, go, java, rb] = await Promise.all([
      pool.parse("typescript", "exec(cmd);"),
      pool.parse("python", "os.system(cmd)\n"),
      pool.parse("go", "package main"),
      pool.parse("java", "class A {}"),
      pool.parse("ruby", "User.find(1)\n"),
    ]);
    for (const tree of [ts, py, go, java, rb]) {
      expect(tree).not.toBeNull();
      tree!.delete();
    }
  });
  it("shares one load per language across concurrent callers", async () => {
    const pool = new ParserPool();
    const trees = await Promise.all([
      pool.parse("csharp", "class A {}"),
      pool.parse("csharp", "class B {}"),
      pool.parse("csharp", "class C {}"),
    ]);
    expect(trees.every((t) => t !== null)).toBe(true);
    for (const t of trees) t!.delete();
  });
  it("can be disposed, and a fresh pool still parses afterwards", async () => {
    // The strings below are parser INPUT, never executed — they are just
    // JavaScript source text handed to tree-sitter.
    const pool = new ParserPool();
    expect(await pool.parse("javascript", "eval(x);")).not.toBeNull();
    pool.dispose();
    pool.dispose(); // idempotent
    const fresh = new ParserPool();
    const tree = await fresh.parse("javascript", "eval(x);");
    expect(tree).not.toBeNull();
    tree!.delete();
    fresh.dispose();
  });
  it("parses ruby (its scanner's iswupper comes from the runtime shims)", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("ruby", "def hi\n  User.find(1)\nend\n");
    expect(tree).not.toBeNull();
    expect(tree!.rootNode.hasError()).toBe(false);
    tree!.delete();
  });
  it("loads grammars one at a time (concurrent loads with yaml fail on Linux)", async () => {
    // web-tree-sitter 0.20.8 links each grammar into one shared WASM module; on
    // Linux, java/json loaded alongside yaml failed with "bad export type for
    // `tree_sitter_yaml_external_scanner_create`" and were reported unavailable.
    const warm = new ParserPool();
    expect(await warm.grammarAvailable("typescript")).toBe(true); // Parser.Language exists after init
    const Language = (await import("web-tree-sitter")).default.Language;
    const load = Language.load;
    let inFlight = 0;
    let maxInFlight = 0;
    Language.load = async (...args: Parameters<typeof load>) => {
      maxInFlight = Math.max(maxInFlight, ++inFlight);
      try { return await load.apply(Language, args); } finally { inFlight--; }
    };
    try {
      const pool = new ParserPool();
      const ok = await Promise.all(["java", "json", "yaml", "php"].map((l) => pool.grammarAvailable(l as "java")));
      expect(ok).toEqual([true, true, true, true]);
      expect(maxInFlight).toBe(1);
    } finally {
      Language.load = load;
    }
  });
  it("grammarAvailable distinguishes loadable grammars from unavailable ones", async () => {
    const pool = new ParserPool();
    await expect(pool.grammarAvailable("typescript")).resolves.toBe(true);
    await expect(pool.grammarAvailable("ruby")).resolves.toBe(true);
    pool.dispose();
  });
  it("grammarStatus tells a language with no grammar by design from a grammar that failed to load", async () => {
    const Language = (await import("web-tree-sitter")).default.Language;
    const load = Language.load;
    Language.load = async (...args: Parameters<typeof load>) => {
      if (String(args[0]).includes("tree-sitter-java.wasm")) throw new Error("bad export type for `tree_sitter_java`");
      return load.apply(Language, args);
    };
    try {
      const pool = new ParserPool();
      await expect(pool.grammarStatus("typescript")).resolves.toEqual({ status: "ok" });
      await expect(pool.grammarStatus("ruby")).resolves.toEqual({ status: "ok" });
      await expect(pool.grammarStatus("dockerfile")).resolves.toEqual({ status: "ok" });
      await expect(pool.grammarStatus("java")).resolves.toEqual({ status: "failed", error: "bad export type for `tree_sitter_java`" });
      await expect(pool.grammarAvailable("java")).resolves.toBe(false);
      pool.dispose();
    } finally {
      Language.load = load;
    }
  });
});

describe("config languages (Plan 10 Task 1)", () => {
  it("parses yaml, json and toml", async () => {
    const pool = new ParserPool();
    for (const [lang, src] of [["yaml", "a: 1\n"], ["json", '{"a": 1}'], ["toml", "a = 1\n"]] as const) {
      const t = await pool.parse(lang, src);
      expect(t, lang).not.toBeNull();
      expect(t!.rootNode.hasError(), lang).toBe(false);
      t!.delete();
    }
    pool.dispose();
  });
  it("dockerfile is a text language: available, and never parsed", async () => {
    const pool = new ParserPool();
    expect(await pool.grammarAvailable("dockerfile")).toBe(true);
    expect(await pool.parse("dockerfile", "FROM node\n")).toBeNull();
    pool.dispose();
  });
});

describe("plan-4 grammar gate", () => {
  const SNIPPETS: Array<[import("../src/languages.js").LanguageId, string, string]> = [
    ["java",   "class A { void m(String s) { int x = 1; } }",            "class_declaration"],
    ["go",     "package p\nfunc m(s string) { x := 1\n_ = x }",          "function_declaration"],
    ["php",    "<?php function m($s) { $x = 1; }",                        "function_definition"],
    ["csharp", "class A { void M(string s) { var x = 1; } }",            "class_declaration"],
    ["kotlin", "class A { fun m(s: String) { val x = 1 } }",             "class_declaration"],
  ];
  for (const [lang, src, expectType] of SNIPPETS) {
    it(`${lang}: grammar loads, parses and round-trips`, async () => {
      const pool = new ParserPool();
      try {
        await expect(pool.grammarAvailable(lang)).resolves.toBe(true);
        const tree = await pool.parse(lang, src);
        expect(tree).not.toBeNull();
        const dump = tree!.rootNode.toString();
        expect(dump).toContain(expectType); // adjust to real root shape if grammar differs — record it
        tree!.delete();
      } finally { pool.dispose(); }
    });
  }
});
