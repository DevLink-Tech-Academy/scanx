import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { ParserPool, type LanguageId, type Tree } from "@scanx-sec/parser";
import { substituteMetavars, metavarName, compilePattern, walk, findMatches, MV_PREFIX } from "@scanx-sec/rules-engine";

const pool = new ParserPool();

describe("substituteMetavars / metavarName", () => {
  it("substitutes $X and ... and round-trips names", () => {
    expect(substituteMetavars("exec($DATA, ...)")).toBe("exec(__SCANX_MV_DATA__, __SCANX_ELLIPSIS__)");
    expect(metavarName(`${MV_PREFIX}DATA__`)).toBe("DATA");
    expect(metavarName("plain")).toBeNull();
  });
  it("substitutes ... as a composite-literal / array element, but never a spread (Plan 8 Task 3)", () => {
    expect(substituteMetavars("T{..., K: true, ...}")).toBe("T{__SCANX_ELLIPSIS__, K: true, __SCANX_ELLIPSIS__}");
    expect(substituteMetavars("[..., 'k' => false, ...]")).toBe("[__SCANX_ELLIPSIS__, 'k' => false, __SCANX_ELLIPSIS__]");
    expect(substituteMetavars("f({...opts})")).toBe("f({...opts})");
    expect(substituteMetavars("g([...xs])")).toBe("g([...xs])");
    // a decorator slot (Plan 8 Task 4)
    expect(substituteMetavars("@...\n@csrf_exempt")).toBe("@__SCANX_ELLIPSIS__\n@csrf_exempt");
  });
  it("does not touch shell-style $vars in lowercase or strings", () => {
    expect(substituteMetavars('run("$HOME/x")')).toBe('run("$HOME/x")'.replace("$HOME", "__SCANX_MV_HOME__"));
    // NOTE: uppercase $HOME IS a metavariable by our syntax — rule authors use lowercase for literals.
  });
});

describe("compilePattern", () => {
  it("compiles a ts call pattern to a call_expression root", async () => {
    const p = await compilePattern(pool, "typescript", "eval($X)");
    expect(p).not.toBeNull();
    expect(p!.root.type).toBe("call_expression");
  });
  it("compiles member patterns and python patterns", async () => {
    const m = await compilePattern(pool, "typescript", "req.query.$X");
    expect(m!.root.type).toBe("member_expression");
    const py = await compilePattern(pool, "python", "os.system($DATA)");
    expect(py!.root.type).toBe("call");
  });
  it("returns null for unparseable patterns", async () => {
    expect(await compilePattern(pool, "typescript", "def not_ts(:")).toBeNull();
  });

  it("deletes the tree for an ERROR-containing pattern instead of leaking it (I4)", async () => {
    let deleteCalls = 0;
    class SpyPool extends ParserPool {
      override async parse(lang: LanguageId, source: string): Promise<Tree | null> {
        const tree = await super.parse(lang, source);
        if (tree) {
          const original = tree.delete.bind(tree);
          tree.delete = () => { deleteCalls++; original(); };
        }
        return tree;
      }
    }
    const result = await compilePattern(new SpyPool(), "typescript", "def not_ts(:");
    expect(result).toBeNull();
    expect(deleteCalls).toBe(1);
  });

  it("unwraps parenthesized expression patterns to the inner node", async () => {
    const p = await compilePattern(pool, "typescript", "({ $WHERE: $DATA })".replace("$WHERE", "$X"));
    // ({ ... }) must unwrap past parenthesized_expression to the object node,
    // otherwise object-literal sink patterns can never match unparenthesized objects.
    expect(p!.root.type).toBe("object");
  });
});

describe("plan-4 pattern compilation per grammar", () => {
  const CASES: Array<[string, string]> = [
    ["java",   "request.getParameter($X)"],
    ["go",     "exec.Command($DATA)"],
    ["php",    "system($DATA)"],
    ["csharp", "Process.Start($DATA)"],
    ["kotlin", "Runtime.getRuntime().exec($DATA)"],
  ];
  for (const [lang, pat] of CASES) {
    it(`${lang}: compiles a representative sink pattern`, async () => {
      const p = await compilePattern(pool, lang as never, pat);
      expect(p).not.toBeNull();
      p!.holdTree.delete();
    });
  }
  it("go: a wrapped pattern compiles to the node type real in-function code uses", async () => {
    // The assertion task-1's `not.toBeNull()` was missing. Unwrapped, go's
    // grammar recovers a bare `exec.Command($DATA)` as a type-conversion node,
    // which can never equal anything in a real file. Pin the compiled root
    // type against the type OBSERVED at the same call site in real go source,
    // rather than against a hardcoded expectation.
    const p = await compilePattern(pool, "go" as never, "exec.Command($DATA)");
    expect(p).not.toBeNull();

    const call = 'exec.Command("ls")';
    const tree = await pool.parse("go" as never, `package main\nfunc h() {\n\t${call}\n}\n`);
    // The innermost node whose text is exactly the call: pre-order puts the
    // statement wrapper first and the call node last.
    const same: string[] = [];
    walk(tree!.rootNode, (n) => { if (n.text === call) same.push(n.type); });
    const callType = same[same.length - 1];
    expect(callType).toBeDefined();
    expect(p!.root.type).toBe(callType);
    tree!.delete();
    p!.holdTree.delete();
  });

  it("go: a multi-argument pattern with quoted literals round-trips through the wrapper", async () => {
    // The shell -c sink: three arguments, two of them string literals. The
    // wrapper must hand back the call node, with the literals intact as
    // argument children (leaf text is what the matcher compares).
    const p = await compilePattern(pool, "go" as never, 'exec.Command("sh", "-c", $DATA)');
    expect(p).not.toBeNull();
    const args = p!.root.childForFieldName("arguments");
    expect(args).not.toBeNull();
    expect(args!.namedChildren.map((c) => c.text)).toEqual(['"sh"', '"-c"', "__SCANX_MV_DATA__"]);
    p!.holdTree.delete();
  });

  it("go: a pattern that escapes the wrapper is reported as uncompilable, not as a wrong root", async () => {
    const p = await compilePattern(pool, "go" as never, "func f() {");
    expect(p).toBeNull();
  });

  it("go: whitespace- and comment-padded pattern text still compiles to the call node", async () => {
    // A YAML block scalar (`pattern: |`) hands compilePattern a TRAILING
    // NEWLINE. When the engine derived the span as offset+text.length, no node
    // was span-equal, the wrapper's whole-body fallback fired, and the pattern
    // root became the body block — a silently wrong root that matches nothing
    // and produces no warning (the wrapper returned non-null, so runner.ts's
    // warnOnce path never runs). The wrapper now declares the span it actually
    // embedded.
    for (const padded of ["  http.Get($DATA)\n", "\n\thttp.Get($DATA)  ", "http.Get($DATA) // note"]) {
      const p = await compilePattern(pool, "go" as never, padded);
      expect(p, `padded pattern ${JSON.stringify(padded)} did not compile`).not.toBeNull();
      expect(p!.root.type, `padded pattern ${JSON.stringify(padded)}`).toBe("call_expression");
      p!.holdTree.delete();
    }
  });

  it("go: an empty/whitespace-only pattern is uncompilable, not the wrapper's body", async () => {
    expect(await compilePattern(pool, "go" as never, "   \n ")).toBeNull();
  });

  it("php: sentinel substitution survives $-variable syntax", async () => {
    // $DATA is a metavar; the sentinel __SCANX_MV_DATA__ (no $) must parse as a
    // plain PHP identifier in call-argument position (spec §5).
    const p = await compilePattern(pool, "php" as never, "include($DATA)");
    expect(p).not.toBeNull();
    p!.holdTree.delete();
  });

  it("php: a metavariable as an assignment target compiles (sigil kept) and matches a real assignment (Plan 12)", async () => {
    // `__SCANX_MV_Q__ = ...` is not PHP (an assignment target must be a
    // variable), so the executor's sigil-keeping retry parses `$Q` as a
    // variable whose name is the metavariable.
    const p = await compilePattern(pool, "php" as never, "$Q = $S");
    expect(p).not.toBeNull();
    const tree = await pool.parse("php" as never, "<?php\n$insert = \"UPDATE t SET a = 1\";\nfoo($x);\n");
    const matches = findMatches(p!.root, tree!.rootNode);
    expect(matches).toHaveLength(1);
    expect(matches[0].captures.get("S")?.text).toBe("\"UPDATE t SET a = 1\"");
    expect(matches[0].captures.get("Q")?.text).toBe("insert");
    tree!.delete();
    p!.holdTree.delete();
  });

  it("php: a single-argument sink pattern actually MATCHES real parsed php source (not just compiles)", async () => {
    // compilePattern !== null is not evidence a pattern works — without the
    // <?php wrapper (task-1), a bare `system($DATA)` parses as an opaque
    // `text` node, which is non-null but matches nothing real. This pins the
    // matcher-level behaviour: the compiled root must actually MATCH the
    // sink call in a real, fully-parsed php file.
    const p = await compilePattern(pool, "php" as never, "system($DATA)");
    expect(p).not.toBeNull();
    const tree = await pool.parse("php" as never, "<?php\n$cmd = $_GET['c'];\nsystem($cmd);\n");
    expect(tree).not.toBeNull();
    const matches = findMatches(p!.root, tree!.rootNode);
    expect(matches).toHaveLength(1);
    expect(matches[0].node.text).toBe("system($cmd)");
    tree!.delete();
    p!.holdTree.delete();
  });

  it("python: a single-argument sink pattern actually MATCHES real parsed python source (not just compiles)", async () => {
    // python is wrapper-free (like js/ts — an expression statement parses
    // fine at top level, no patternWrapper needed), so this isn't chasing a
    // wrapper round-trip bug the way the php/csharp tests above are. It's
    // the same Task 5 discipline applied anyway: compilePattern returning
    // non-null is not evidence a pattern works in real, in-function code —
    // this pins the matcher-level behaviour with a deliberately
    // single-argument sink (os.system($DATA)), not the multi-arg
    // subprocess.call/.run shape, so a multi-arg pattern cannot pass this
    // check by accident.
    const p = await compilePattern(pool, "python" as never, "os.system($DATA)");
    expect(p).not.toBeNull();
    const tree = await pool.parse(
      "python" as never,
      "def run():\n    cmd = request.args.get('cmd')\n    os.system(cmd)\n",
    );
    expect(tree).not.toBeNull();
    const matches = findMatches(p!.root, tree!.rootNode);
    expect(matches).toHaveLength(1);
    expect(matches[0].node.text).toBe("os.system(cmd)");
    tree!.delete();
    p!.holdTree.delete();
  });

  it("csharp: a single-argument sink pattern actually MATCHES real parsed csharp source (not just compiles)", async () => {
    // compilePattern !== null is not evidence a pattern works — standalone
    // C# pattern text parses as a top-level `global_statement` (task-1),
    // never the `invocation_expression` real code inside a class/method
    // produces. This pins the matcher-level behaviour: the compiled root
    // must actually MATCH the sink call in a real, fully-parsed csharp file.
    // Deliberately single-argument (Process.Start($DATA)), not the
    // multi-arg cmd-injection shape, so a multi-arg pattern cannot pass this
    // check by accident.
    const p = await compilePattern(pool, "csharp" as never, "Process.Start($DATA)");
    expect(p).not.toBeNull();
    const tree = await pool.parse(
      "csharp" as never,
      'class A { void M(string cmd){ Process.Start(cmd); } }',
    );
    expect(tree).not.toBeNull();
    const matches = findMatches(p!.root, tree!.rootNode);
    expect(matches).toHaveLength(1);
    expect(matches[0].node.text).toBe("Process.Start(cmd)");
    tree!.delete();
    p!.holdTree.delete();
  });

  it("csharp: an assignment-shaped sink pattern ($CMD.CommandText = $DATA) matches a real assignment_expression", async () => {
    // Verifies the brief's Note 5 concern directly: the engine's sink loop
    // (taint.ts) iterates every node in the unit and calls clauseMatches
    // structurally — it is not call-arg-only, so a non-call, assignment-
    // shaped sink pattern is expected to round-trip through the wrapper and
    // match real assignment_expression nodes exactly like any other pattern.
    const p = await compilePattern(pool, "csharp" as never, "$CMD.CommandText = $DATA");
    expect(p).not.toBeNull();
    expect(p!.root.type).toBe("assignment_expression");
    const tree = await pool.parse(
      "csharp" as never,
      'class A { void M(SqlCommand cmd, string s){ cmd.CommandText = s; } }',
    );
    expect(tree).not.toBeNull();
    const matches = findMatches(p!.root, tree!.rootNode);
    expect(matches).toHaveLength(1);
    expect(matches[0].node.text).toBe("cmd.CommandText = s");
    tree!.delete();
    p!.holdTree.delete();
  });

  it("csharp: Request.QueryString[$X] (element_access_expression, not call-shaped) matches real source", async () => {
    const p = await compilePattern(pool, "csharp" as never, "Request.QueryString[$X]");
    expect(p).not.toBeNull();
    expect(p!.root.type).toBe("element_access_expression");
    const tree = await pool.parse(
      "csharp" as never,
      'class A { void M(){ var id = Request.QueryString["id"]; } }',
    );
    expect(tree).not.toBeNull();
    const matches = findMatches(p!.root, tree!.rootNode);
    expect(matches).toHaveLength(1);
    tree!.delete();
    p!.holdTree.delete();
  });

  it("csharp: whitespace-padded, newline-padded, and comment-trailing pattern text all still MATCH real source", async () => {
    // Fix round (Task 9 review, finding F1): `comment` IS a named node in
    // this grammar (the original claim otherwise was false — see
    // task-9-report.md's fix-report section). A trailing `//` comment
    // embedded in the pattern text used to surface as an extra named
    // sibling — at the wrapper's block level when the pattern text supplied
    // its own `;`, or one level deeper (inside the statement node itself,
    // alongside a synthetic MISSING `;`) when it did not — and broke the
    // match silently either way. `wrap()` now strips a trailing line
    // comment before embedding, which fixes both. The real, in-class call
    // site every case below is checked against is `Process.Start(cmd);`.
    const realSrc = 'class A { void M(string cmd){ Process.Start(cmd); } }';
    const tree = await pool.parse("csharp" as never, realSrc);
    expect(tree).not.toBeNull();

    // Padding-only forms (no comment): the compiled root is the call node
    // itself, exactly like the unpadded baseline.
    for (const padded of ["  Process.Start($DATA)\n", "\n\tProcess.Start($DATA)  "]) {
      const p = await compilePattern(pool, "csharp" as never, padded);
      expect(p, `padded pattern ${JSON.stringify(padded)} did not compile`).not.toBeNull();
      expect(p!.root.type, `padded pattern ${JSON.stringify(padded)}`).toBe("invocation_expression");
      const matches = findMatches(p!.root, tree!.rootNode);
      expect(matches, `padded pattern ${JSON.stringify(padded)}`).toHaveLength(1);
      p!.holdTree.delete();
    }

    // Comment-trailing, UNTERMINATED (no `;` in the pattern text — this
    // pack's own wrapper never adds one either): without the fix this
    // pattern's own statement node grew a MISSING `;` and a `comment`
    // sibling, and was returned as a (non-matching) span-equal root before
    // the block-level fallback ever ran. Now the comment is stripped before
    // embedding, so behaviour is identical to the plain unpadded case.
    {
      const pat = "Process.Start($DATA) // trailing comment";
      const p = await compilePattern(pool, "csharp" as never, pat);
      expect(p, `comment-trailing pattern did not compile`).not.toBeNull();
      expect(p!.root.type).toBe("invocation_expression");
      const matches = findMatches(p!.root, tree!.rootNode);
      expect(matches, `unterminated + comment pattern ${JSON.stringify(pat)}`).toHaveLength(1);
      p!.holdTree.delete();
    }

    // Comment-trailing, SEMICOLON-TERMINATED (the pattern text supplies its
    // own `;`, as someone copy-pasting a real source line would): without
    // the fix, the comment landed as a sibling of the statement at the
    // wrapper's block level, and the block-fallback returned the whole
    // block (2 named children in span) instead of the statement — 0
    // matches. The compiled root here is `expression_statement`, not
    // `invocation_expression` (the pattern text's own `;` is embedded and
    // becomes part of the declared span, so the call node alone no longer
    // covers it) — still a CORRECT root: real code's
    // `Process.Start(cmd);` is exactly the same expression_statement shape,
    // so it matches structurally regardless.
    {
      const pat = "Process.Start($DATA); // trailing comment";
      const p = await compilePattern(pool, "csharp" as never, pat);
      expect(p, `semicolon + comment pattern did not compile`).not.toBeNull();
      expect(p!.root.type).toBe("expression_statement");
      const matches = findMatches(p!.root, tree!.rootNode);
      expect(matches, `semicolon-terminated + comment pattern ${JSON.stringify(pat)}`).toHaveLength(1);
      p!.holdTree.delete();
    }

    tree!.delete();
  });

  it("csharp: the comment strip is quote-aware — a //-bearing string literal in the pattern text is never corrupted", async () => {
    // Fix round 2 (Task 9 review, finding F2, a new defect found while
    // re-reviewing the F1 fix): the ORIGINAL stripTrailingComment used a
    // plain end-anchored regex (`/[ \t]*\/\/[^\n]*$/`), which strips from
    // the FIRST "//" ANYWHERE in the text — including one that is part of a
    // string literal's own content, not a comment at all. Reviewer
    // counterexample: a URL literal. Before this fix,
    // `$WC.DownloadString("https://evil.com/x")` was silently corrupted to
    // `$WC.DownloadString("https:` — a truncated, unclosed string literal —
    // before it ever reached the parser. Same silent-pattern-death class as
    // F1, one layer earlier, and inert only because no rule in this pack
    // happened to ship a "//"-bearing pattern (ssrf.ts's sink patterns are
    // metavariable-shaped, `$WC.DownloadString($DATA)`, never a literal URL).
    const realSrc = 'class A { void M(WebClient wc){ wc.DownloadString("https://evil.com/x"); } }';
    const tree = await pool.parse("csharp" as never, realSrc);
    expect(tree).not.toBeNull();

    // (a) The counterexample itself: a "//"-bearing string literal with NO
    // trailing comment. Must compile to the call node (unchanged, nothing
    // to strip) and match the real call with that exact URL argument.
    {
      const pat = '$WC.DownloadString("https://evil.com/x")';
      const p = await compilePattern(pool, "csharp" as never, pat);
      expect(p, `URL-literal pattern did not compile`).not.toBeNull();
      expect(p!.root.type).toBe("invocation_expression");
      const matches = findMatches(p!.root, tree!.rootNode);
      expect(matches, `URL-literal pattern ${JSON.stringify(pat)}`).toHaveLength(1);
      expect(matches[0]!.node.text).toBe('wc.DownloadString("https://evil.com/x")');
      p!.holdTree.delete();
    }

    // (b) The same "//"-bearing literal, PLUS a genuine trailing comment
    // after it. Per findTrailingCommentStart's documented behaviour, the
    // scan correctly resolves past the string literal (tracking quote
    // state) and finds the real trailing "//" starting after the closing
    // `"` — stripped, and the pattern still matches, exactly like the
    // plain-identifier comment-trailing case already covered above.
    {
      const pat = '$WC.DownloadString("https://evil.com/x") // trailing comment';
      const p = await compilePattern(pool, "csharp" as never, pat);
      expect(p, `URL-literal + trailing comment pattern did not compile`).not.toBeNull();
      expect(p!.root.type).toBe("invocation_expression");
      const matches = findMatches(p!.root, tree!.rootNode);
      expect(matches, `URL-literal + trailing comment pattern ${JSON.stringify(pat)}`).toHaveLength(1);
      expect(matches[0]!.node.text).toBe('wc.DownloadString("https://evil.com/x")');
      p!.holdTree.delete();
    }

    tree!.delete();
  });
});

describe("no-hardcoding ratchet (pattern.ts)", () => {
  it("quotes no grammar node types beyond the documented WRAPPERS allow-list", async () => {
    const src = await readFile(new URL("../src/pattern.ts", import.meta.url), "utf8");
    const allowed = new Set(["program", "module", "expression_statement", "source_file", "compilation_unit", "parenthesized_expression"]);
    const quoted = [...src.matchAll(/["'`]([a-z][a-z0-9]*(?:_[a-z0-9]+)+)["'`]/g)].map((m) => m[1]);
    for (const q of quoted) expect(allowed, `unexpected node-type literal '${q}' in pattern.ts`).toContain(q);
  });

  it("quotes none of Ruby's single-word node types (spec §9.3)", async () => {
    const src = await readFile(new URL("../src/pattern.ts", import.meta.url), "utf8");
    // mostly single words, which the snake_case scan above cannot see
    for (const t of [
      "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
      "hash", "string", "constant", "regex", "heredoc_beginning", "element_reference",
    ]) {
      for (const q of ['"', "'", "`"])
        expect(src, `pattern.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
    }
  });
});

describe("ruby patterns (no pattern wrapper)", () => {
  /** Matches of `pattern` in ruby `src`, as [matched text, captures by name]. */
  const rbMatches = async (pattern: string, src: string): Promise<{ text: string; caps: Record<string, string> }[]> => {
    const p = await compilePattern(pool, "ruby", pattern);
    expect(p, pattern).not.toBeNull();
    const tree = await pool.parse("ruby", src);
    expect(tree!.rootNode.hasError(), src).toBe(false);
    try {
      return findMatches(p!.root, tree!.rootNode, p!.argWrapperTypes, p!.commentTypes, undefined, p!.typeAliases, p!.operatorTypes, p!.omittableChildren)
        .map((m) => ({ text: m.node.text, caps: Object.fromEntries([...m.captures].map(([k, v]) => [k, v.text])) }));
    } finally {
      tree!.delete();
      p!.holdTree.delete();
    }
  };

  it("compiles representative rule patterns without a wrapper", async () => {
    const cases: Array<[string, string]> = [
      ["system($DATA)", "call"],
      ["$M.where($DATA, ...)", "call"],
      ["render(..., inline: $X, ...)", "call"],
      ["$P.permit(..., :admin, ...)", "call"],
      ["def $F(...)\n  ...\nend", "method"],
      ["`...`", "subshell"],
      ["params", "identifier"],
    ];
    for (const [pat, type] of cases) {
      const p = await compilePattern(pool, "ruby", pat);
      expect(p, pat).not.toBeNull();
      expect(p!.root.type, pat).toBe(type);
      p!.holdTree.delete();
    }
  });

  it("parens or not, a call pattern matches every call form identically", async () => {
    const src = 'system("ls #{d}")\nsystem "ls #{d}"\nKernel.system "x"\n';
    const hits = await rbMatches("system($DATA)", src);
    expect(hits.map((h) => h.text)).toEqual(['system("ls #{d}")', 'system "ls #{d}"']);
    expect(hits.map((h) => h.caps.DATA)).toEqual(['"ls #{d}"', '"ls #{d}"']);
    // and a no-parens pattern matches a parenthesised call
    expect((await rbMatches('system "ls"', 'system("ls")\nsystem "ls"\n')).map((h) => h.text))
      .toEqual(['system("ls")', 'system "ls"']);
  });

  it("metavariables bind in receiver, method and argument positions", async () => {
    const src = 'User.where("id = #{x}", 1)\nPost.where(q)\n';
    const recv = await rbMatches("$M.where($DATA, ...)", src);
    expect(recv.map((h) => [h.caps.M, h.caps.DATA])).toEqual([["User", '"id = #{x}"'], ["Post", "q"]]);
    const meth = await rbMatches("User.$METHOD($Q, ...)", src);
    expect(meth.map((h) => [h.caps.METHOD, h.caps.Q])).toEqual([["where", '"id = #{x}"']]);
    const perm = await rbMatches("$P.permit(..., :admin, ...)", "params.require(:u).permit(:name, :admin)\nparams.permit(:name)\n");
    expect(perm.map((h) => h.caps.P)).toEqual(["params.require(:u)"]);
    const inline = await rbMatches("render(..., inline: $X, ...)", 'render status: 200, inline: "<%= x %>"\nrender plain: "x"\n');
    expect(inline.map((h) => h.caps.X)).toEqual(['"<%= x %>"']);
  });

  it("a statement ellipsis in a method body matches a body of any length", async () => {
    const src = "def a()\n  z\nend\ndef b(x)\n  y = 1\n  z(x)\nend\ndef c\n  z\nend\n";
    const hits = await rbMatches("def $F(...)\n  ...\nend", src);
    expect(hits.map((h) => h.caps.F)).toEqual(["a", "b"]);
    // Grammar fact for rule authors: `def c` (no parentheses, no parameters) has NO
    // `parameters` child at all, so `def $F(...)` cannot match it; `def $F` does.
    expect((await rbMatches("def $F\n  ...\nend", src)).map((h) => h.caps.F)).toEqual(["c"]);
    // ... and an EMPTY method has no `body` child, so a `...` body does not match it.
    expect(await rbMatches("def $F(...)\n  ...\nend", "def e()\nend\n")).toEqual([]);
  });

  it("a hash-pair pattern compiles to `pair` and matches in a hash literal or a keyword-argument list", async () => {
    const p = await compilePattern(pool, "ruby", "httponly: false");
    expect(p!.root.type).toBe("pair");
    p!.holdTree.delete();
    const src = [
      'cookies[:x] = { value: v, httponly: false }',
      'Rails.application.config.session_store :cookie_store, key: "k", httponly: false',
      'cookies[:y] = { value: v, httponly: true }',
      "",
    ].join("\n");
    expect((await rbMatches("httponly: false", src)).map((h) => h.text)).toEqual(["httponly: false", "httponly: false"]);
    // the rocket forms
    expect((await rbMatches(":secure => false", "x = { :secure => false }\n")).length).toBe(1);
    expect((await rbMatches('"secure" => false', 'x = { "secure" => false }\n')).length).toBe(1);
    // a metavariable rocket key compiles to the pair (not a rightward pattern match)
    const mk = await compilePattern(pool, "ruby", "$K => $V");
    expect(mk!.root.type).toBe("pair");
    mk!.holdTree.delete();
    expect((await rbMatches("$K => $V", "x = { 'a' => 1 }\n")).map((h) => [h.caps.K, h.caps.V])).toEqual([["'a'", "1"]]);
    expect((await rbMatches("'k' => $V", "x = { 'k' => 2, 'j' => 3 }\n")).map((h) => h.caps.V)).toEqual(["2"]);
    // a scope resolution is not a pair
    const scoped = await compilePattern(pool, "ruby", "Foo::Bar.new($X)");
    expect(scoped!.root.type).toBe("call");
    scoped!.holdTree.delete();
  });

  it("a symbol slot cannot hold a metavariable: `:$X` compiles to a literal symbol leaf and is dead", async () => {
    // Documented for rule authors (ruby.ts header): write `$S` plus a constraint `^:name$`.
    const p = await compilePattern(pool, "ruby", "params[:$K]");
    expect(p).not.toBeNull();
    let sym = "";
    walk(p!.root, (n) => { if (n.type === "simple_symbol") sym = n.text; });
    expect(sym).toBe(":__SCANX_MV_K__");
    p!.holdTree.delete();
    expect(await rbMatches("params[:$K]", "params[:id]\n")).toEqual([]);
    expect(await rbMatches("send(:$M)", "send(:destroy)\n")).toEqual([]);
    // the supported spelling
    expect((await rbMatches("params[$S]", "params[:id]\n")).map((h) => h.caps.S)).toEqual([":id"]);
  });

  // Task 8a P3: a call carrying a block (`block` field) still matches a pattern
  // that has none (LanguageSupport.omittableChildren); a pattern WITH a block
  // still demands one.
  it("a call pattern without a block matches the same call carrying a block", async () => {
    const src = [
      'Open3.popen3("tar xf #{a}") { |i, o, e, t| t.value }',
      'Open3.popen3("ls")',
      "Net::HTTP.start(h) do |http|",
      "  http.get(u)",
      "end",
      "File.open(p) { |f| f.read }",
      "IO.popen(c) { |io| io.read }",
      "system(cmd) do",
      "end",
      "",
    ].join("\n");
    expect((await rbMatches("Open3.$O3($DATA, ...)", src)).map((h) => [h.caps.O3, h.caps.DATA]))
      .toEqual([["popen3", '"tar xf #{a}"'], ["popen3", '"ls"']]);
    expect((await rbMatches("Net::HTTP.start($H, ...)", src)).map((h) => h.caps.H)).toEqual(["h"]);
    expect((await rbMatches("File.open($P)", src)).map((h) => h.caps.P)).toEqual(["p"]);
    expect((await rbMatches("IO.popen($C, ...)", src)).map((h) => h.caps.C)).toEqual(["c"]);
    expect((await rbMatches("system($DATA)", src)).map((h) => h.caps.DATA)).toEqual(["cmd"]);
    // the block's own calls still match on their own
    expect((await rbMatches("$X.read", src)).map((h) => h.caps.X)).toEqual(["f", "io"]);
  });
  it("omitting the block never relaxes anything else", async () => {
    const src = 'Open3.popen3("ls", x) { |i| i }\nFile.open(p) { |f| f.read }\n';
    // arguments still have to match exactly
    expect(await rbMatches("Open3.popen3($DATA)", src)).toEqual([]);
    expect(await rbMatches("File.open($P, $M)", src)).toEqual([]);
    // a pattern that HAS a block still requires a matching one
    expect((await rbMatches("File.open($P) { |$F| $F.read }", src)).map((h) => h.caps.P)).toEqual(["p"]);
    expect(await rbMatches("File.open($P) { |$F| $F.write }", src)).toEqual([]);
    expect(await rbMatches("File.open($P) { |$F| $F.read }", "File.open(p)\n")).toEqual([]);
  });

  // Task 8a follow-up: an argument list that is ONLY an ellipsis also matches a
  // call with no `arguments` child at all (omittableChildren `ifEllipsis`).
  it("an ellipsis-only argument list matches a call with no arguments (block-only calls)", async () => {
    const src = [
      "Thread.new { work }",
      "Account.transaction do",
      "  save!",
      "end",
      "Thread.new(a) { work }",
      "Thread.new",
      "Thread.start { work }",
      "thread_new { work }",
      "",
    ].join("\n");
    expect((await rbMatches("Thread.new(...)", src)).map((h) => h.text.split("\n")[0]))
      .toEqual(["Thread.new { work }", "Thread.new(a) { work }", "Thread.new"]);
    expect((await rbMatches("$M.transaction(...)", src)).map((h) => h.caps.M)).toEqual(["Account"]);
    // receiver-less: a bare `foo { }` call, never an unrelated name or a bare local
    expect((await rbMatches("loop(...)", "loop { x }\nloop\nloops { x }\n")).map((h) => h.text)).toEqual(["loop { x }"]);
    expect(await rbMatches("foo(...)", "bar { x }\nfoo = 1\nbar(foo)\n")).toEqual([]);
  });
  it("a non-ellipsis argument pattern still needs arguments; empty parens are pinned", async () => {
    expect(await rbMatches("Thread.new($X)", "Thread.new { work }\n")).toEqual([]);
    expect(await rbMatches("Thread.new($X, ...)", "Thread.new { work }\n")).toEqual([]);
    // `foo()` (empty parens) matches only a call that has an (empty) argument list
    const src = "foo { x }\nfoo() { x }\nfoo()\nfoo(1)\n";
    expect((await rbMatches("foo()", src)).map((h) => h.text)).toEqual(["foo() { x }", "foo()"]);
    // an argument-less pattern does not swallow arguments
    expect((await rbMatches("$O.bar", "o.bar\no.bar(1)\n")).map((h) => h.text)).toEqual(["o.bar"]);
  });

  it("the documented non-parsing positions are reported uncompilable, never a wrong root", async () => {
    expect(await compilePattern(pool, "ruby", "class $C < ApplicationController\nend")).toBeNull();
    expect(await compilePattern(pool, "ruby", "@$Q")).toBeNull();
  });
});
