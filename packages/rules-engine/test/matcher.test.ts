import { describe, it, expect } from "vitest";
import { ParserPool } from "@scanx-sec/parser";
import { compilePattern, findMatches } from "@scanx-sec/rules-engine";

const pool = new ParserPool();
type Lang = "typescript" | "python" | "go" | "kotlin" | "csharp" | "php" | "java";
async function pat(lang: Lang, p: string) { return (await compilePattern(pool, lang as never, p))!; }
async function src(lang: Lang, s: string) { return (await pool.parse(lang as never, s))!.rootNode; }

describe("findMatches", () => {
  it("matches exact calls and captures metavariables", async () => {
    const p = await pat("typescript", "eval($X)");
    const s = await src("typescript", 'const a = eval(userInput);\neval("static");\nnotEval(x);\n');
    const ms = findMatches(p.root, s);
    expect(ms).toHaveLength(2);
    expect(ms[0].captures.get("X")!.text).toBe("userInput");
  });
  it("matches member chains", async () => {
    const p = await pat("typescript", "req.query.$X");
    const s = await src("typescript", "const a = req.query.name; const b = req.body.name; const c = req.query.id;");
    expect(findMatches(p.root, s).map((m) => m.captures.get("X")!.text)).toEqual(["name", "id"]);
  });
  it("repeated metavariables must be equal", async () => {
    const p = await pat("typescript", "assertEq($A, $A)");
    const s = await src("typescript", "assertEq(x, x); assertEq(x, y);");
    expect(findMatches(p.root, s)).toHaveLength(1);
  });
  it("ellipsis matches remaining call arguments", async () => {
    const p = await pat("typescript", "exec($DATA, ...)");
    const s = await src("typescript", "exec(cmd); exec(cmd, opts); exec(cmd, opts, cb); other(cmd);");
    expect(findMatches(p.root, s)).toHaveLength(3);
  });
  it("works in python too", async () => {
    const p = await pat("python", "os.system($D)");
    const s = await src("python", "import os\nos.system(cmd)\nos.popen(cmd)\n");
    expect(findMatches(p.root, s)).toHaveLength(1);
  });

  // The assertions that fail without the executor's patternWrapper hook: go
  // sink patterns compile "successfully" without it, but match NOTHING in real
  // go source (task-1-report.md). Matching, not compiling, is the contract.
  const GO_FILE = [
    "package main",
    "",
    'import (\n\t"net/http"\n\t"os/exec"\n)',
    "",
    "func handle(r *http.Request) {",
    '\tcmd := r.FormValue("cmd")',
    "\texec.Command(cmd)",
    '\texec.Command("sh", "-c", cmd)',
    '\texec.Command("bash", "-c", cmd)',
    '\texec.Command("ls", "-l")',
    "}",
  ].join("\n");

  it("go: a SINGLE-ARGUMENT sink pattern matches a real call (the task-1 false positive)", async () => {
    // The discriminating case. A one-argument `pkg.Fn(x)` at file scope is
    // syntactically a type conversion, so without the executor's
    // patternWrapper this pattern compiles to a type-conversion node and
    // matches nothing — which is exactly what task-1's compile-only assertion
    // failed to notice. Multi-argument patterns cannot be conversions and so
    // happen to survive unwrapped; this one does not.
    const p = await pat("go", "http.Get($DATA)");
    const s = await src("go", 'package p\nfunc f(u string) {\n\thttp.Get(u)\n\thttp.Post(u, "text/plain", nil)\n}\n');
    const ms = findMatches(p.root, s);
    expect(ms).toHaveLength(1);
    expect(ms[0].captures.get("DATA")!.text).toBe("u");
  });

  it("go: a padded single-argument pattern still MATCHES real source", async () => {
    // Compiling to the right node type is not enough — the padded pattern must
    // actually fire. This is the end-to-end form of the YAML-block-scalar bug.
    const p = await pat("go", "  http.Get($DATA)\n");
    const s = await src("go", 'package p\nfunc f(u string) {\n\thttp.Get(u)\n\thttp.Post(u, "text/plain", nil)\n}\n');
    const ms = findMatches(p.root, s);
    expect(ms).toHaveLength(1);
    expect(ms[0].captures.get("DATA")!.text).toBe("u");
  });

  it("go: a sink pattern matches real calls inside a parsed go file", async () => {
    const p = await pat("go", "exec.Command($DATA, ...)");
    const s = await src("go", GO_FILE);
    const ms = findMatches(p.root, s);
    expect(ms).toHaveLength(4);
    expect(ms.map((m) => m.captures.get("DATA")!.text)).toEqual(["cmd", '"sh"', '"bash"', '"ls"']);
  });

  it("go: quoted string literals in a pattern match by leaf text", async () => {
    // Pins the go.shell-injection sink shape: interpreted_string_literal is a
    // LEAF in this grammar, so the matcher's text comparison decides it — no
    // constraints fallback needed.
    const p = await pat("go", 'exec.Command("sh", "-c", $DATA)');
    const s = await src("go", GO_FILE);
    const ms = findMatches(p.root, s);
    expect(ms).toHaveLength(1);
    expect(ms[0].captures.get("DATA")!.text).toBe("cmd");
  });

  it("go: a source pattern matches a method chain in real go source", async () => {
    const p = await pat("go", "r.URL.Query().Get($X)");
    const s = await src("go", 'package p\nfunc h(r *http.Request) {\n\t_ = r.URL.Query().Get("q")\n\t_ = r.FormValue("q")\n}\n');
    const ms = findMatches(p.root, s);
    expect(ms).toHaveLength(1);
    expect(ms[0].captures.get("X")!.text).toBe('"q"');
  });
});

/**
 * THE ELLIPSIS REGRESSION MATRIX (Plan 5 W2). `...` must mean "zero or more
 * remaining arguments" in EVERY grammar, including the ones that wrap each
 * call argument in a dedicated node (kotlin `value_argument`, csharp
 * `argument`) where it used to consume exactly ONE wrapper.
 *
 * The shapes this pins, dumped from the pinned grammars (scratch probe, Plan 5
 * Task 1):
 *   - FLAT (go/js/ts/python/java/php): `exec.Command(a, b)` ->
 *     call_expression[selector_expression, argument_list[identifier,
 *     identifier]] — the sentinel is a LEAF child of the argument list, in the
 *     pattern AND in real source.
 *   - WRAPPING (kotlin): `db.rawQuery(q, null)` -> call_expression[
 *     navigation_expression, call_suffix[value_arguments[value_argument,
 *     value_argument]]]. The PATTERN's `...` lands as
 *     `value_argument[simple_identifier "__SCANX_ELLIPSIS__"]`.
 *   - WRAPPING (csharp): `Process.Start(a, b)` -> invocation_expression[
 *     member_access_expression, argument_list[argument, argument]], and the
 *     pattern's `...` is `argument[identifier "__SCANX_ELLIPSIS__"]`.
 *
 * The unwrap is PATTERN-SIDE only: real-source children stay wrapped and are
 * consumed positionally by the zero-or-more logic, never re-matched.
 */
describe("ellipsis is zero-or-more in every grammar", () => {
  const KT = [
    "class A {",
    "  fun m(db: SQLiteDatabase, q: String, s: Any) {",
    "    db.rawQuery(q)",
    "    db.rawQuery(q, null)",
    "    db.rawQuery(q, null, s)",
    "    db.execSQL(q)",
    "    other.rawQuery(q)",
    "  }",
    "}",
  ].join("\n");

  const CS = [
    "class A {",
    "  void M(string exe, string args, object o) {",
    "    Process.Start(exe);",
    "    Process.Start(exe, args);",
    "    Process.Start(exe, args, o);",
    "    Other.Start(exe);",
    "  }",
    "}",
  ].join("\n");

  const GO = [
    "package p",
    "func f(a string, b string, c string) {",
    "\texec.Command(a)",
    "\texec.Command(a, b)",
    "\texec.Command(a, b, c)",
    "\tother.Command(a)",
    "}",
  ].join("\n");

  // ---- flat-grammar CONTROL: already green, pins byte-identity ------------
  it("go (flat): a trailing ellipsis matches 1-, 2- and 3-argument calls", async () => {
    const p = await pat("go", "exec.Command($DATA, ...)");
    const s = await src("go", GO);
    const ms = findMatches(p.root, s, p.argWrapperTypes);
    expect(ms).toHaveLength(3);
    expect(ms.map((m) => m.captures.get("DATA")!.text)).toEqual(["a", "a", "a"]);
  });

  it("go: declares only element wrappers (composite literal, statement, struct field), so call arguments stay flat", async () => {
    const p = await pat("go", "exec.Command($DATA, ...)");
    // Plan 8 Task 3: literal_element (one element of a composite literal) is
    // go's only wrapper; call arguments never parse inside it.
    expect(p.argWrapperTypes).toEqual(["literal_element", "expression_statement", "field_declaration"]);
    // byte-identity: passing the (absent) wrapper list changes nothing at all.
    const s = await src("go", GO);
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text))
      .toEqual(findMatches(p.root, s).map((m) => m.node.text));
  });

  // ---- wrapping grammars: the regression ---------------------------------
  it("kotlin: a trailing ellipsis matches 1-, 2- and 3-argument calls", async () => {
    const p = await pat("kotlin", "$DB.rawQuery($DATA, ...)");
    const s = await src("kotlin", KT);
    const ms = findMatches(p.root, s, p.argWrapperTypes);
    expect(ms.map((m) => m.node.text)).toEqual([
      "db.rawQuery(q)", "db.rawQuery(q, null)", "db.rawQuery(q, null, s)", "other.rawQuery(q)",
    ]);
    expect(ms.map((m) => m.captures.get("DATA")!.text)).toEqual(["q", "q", "q", "q"]);
  });

  it("csharp: a trailing ellipsis matches 1-, 2- and 3-argument calls", async () => {
    const p = await pat("csharp", "Process.Start($DATA, ...)");
    const s = await src("csharp", CS);
    const ms = findMatches(p.root, s, p.argWrapperTypes);
    expect(ms.map((m) => m.node.text)).toEqual([
      "Process.Start(exe)", "Process.Start(exe, args)", "Process.Start(exe, args, o)",
    ]);
    expect(ms.map((m) => m.captures.get("DATA")!.text)).toEqual(["exe", "exe", "exe"]);
  });

  it("csharp: the object-creation sink shape behaves the same", async () => {
    const p = await pat("csharp", "new SqlCommand($DATA, ...)");
    const s = await src("csharp", "class A { void M(string q, object c) { new SqlCommand(q); new SqlCommand(q, c); } }");
    const ms = findMatches(p.root, s, p.argWrapperTypes);
    expect(ms.map((m) => m.captures.get("DATA")!.text)).toEqual(["q", "q"]);
  });

  // ---- the SOLE-argument ellipsis corner -----------------------------------
  // `f(...)` is the one shape where the ellipsis is the pattern's ONLY
  // argument child, so the zero-or-more branch runs with restPatterns === 0
  // against an argument list that may itself be EMPTY (nc.length === 0). That
  // is the degenerate end of the arithmetic — `ni = nc.length - 0` must land
  // exactly on nc.length for the final `ni === nc.length` check to hold — and
  // it is reached only here, never by the trailing-ellipsis cases above.
  it("kotlin: a SOLE ellipsis matches 0-, 1- and 2-argument calls", async () => {
    const p = await pat("kotlin", "$DB.execSQL(...)");
    const s = await src("kotlin", [
      "class A {",
      "  fun m(db: SQLiteDatabase, q: String, a: Any) {",
      "    db.execSQL()",
      "    db.execSQL(q)",
      "    db.execSQL(q, a)",
      "    db.rawQuery(q)",
      "  }",
      "}",
    ].join("\n"));
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text))
      .toEqual(["db.execSQL()", "db.execSQL(q)", "db.execSQL(q, a)"]);
  });

  it("csharp: a SOLE ellipsis matches 0-, 1- and 2-argument calls", async () => {
    const p = await pat("csharp", "Process.Start(...)");
    const s = await src("csharp", [
      "class A {",
      "  void M(string exe, string args) {",
      "    Process.Start();",
      "    Process.Start(exe);",
      "    Process.Start(exe, args);",
      "    Process.Kill(exe);",
      "  }",
      "}",
    ].join("\n"));
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text))
      .toEqual(["Process.Start()", "Process.Start(exe)", "Process.Start(exe, args)"]);
  });

  it("go (flat control): a SOLE ellipsis matches 0-, 1- and 2-argument calls", async () => {
    const p = await pat("go", "exec.Command(...)");
    const s = await src("go", [
      "package p",
      "func f(a string, b string) {",
      "\texec.Command()",
      "\texec.Command(a)",
      "\texec.Command(a, b)",
      "\tother.Command(a)",
      "}",
    ].join("\n"));
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text))
      .toEqual(["exec.Command()", "exec.Command(a)", "exec.Command(a, b)"]);
  });

  it("wrapping grammars: a wrapper holding anything else stays an ORDINARY argument", async () => {
    // `$DB.rawQuery($DATA, null)` must still be exact-arity-2: the second
    // wrapper's content is not the sentinel, so it is matched, not skipped.
    const p = await pat("kotlin", "$DB.rawQuery($DATA, null)");
    const s = await src("kotlin", KT);
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text))
      .toEqual(["db.rawQuery(q, null)"]);
  });

  it("the wrapper unwrap is OPT-IN: without the executor's list, nothing changes", async () => {
    // The gate that guarantees byte-identity for every flat grammar: the new
    // code path is reachable only through an executor-declared wrapper list.
    const p = await pat("kotlin", "$DB.rawQuery($DATA, ...)");
    const s = await src("kotlin", KT);
    expect(findMatches(p.root, s).map((m) => m.node.text)).toEqual(["db.rawQuery(q, null)"]);
  });
});

describe("several ellipses in one list (Plan 8 Task 3)", () => {
  it("python: a keyword argument matches at ANY position between two ellipses", async () => {
    const p = await pat("python", "$F(..., verify=False, ...)");
    const s = await src("python", [
      "requests.get(u, verify=False)",
      "requests.post(u, data=b, verify=False, timeout=5)",
      "f(verify=False)",
      "requests.get(u, verify=True)",
      "requests.get(u)",
    ].join("\n"));
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text)).toEqual([
      "requests.get(u, verify=False)",
      "requests.post(u, data=b, verify=False, timeout=5)",
      "f(verify=False)",
    ]);
  });

  it("typescript: an object property matches at any position", async () => {
    const p = await pat("typescript", "({ ..., rejectUnauthorized: false, ... })");
    const s = await src("typescript", [
      "a({ rejectUnauthorized: false });",
      "b({ host: h, rejectUnauthorized: false, port: 1 });",
      "c({ rejectUnauthorized: true, host: h });",
    ].join("\n"));
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text)).toEqual([
      "{ rejectUnauthorized: false }",
      "{ host: h, rejectUnauthorized: false, port: 1 }",
    ]);
  });

  it("go: a keyed element matches inside a multi-field composite literal", async () => {
    const p = await pat("go", "tls.Config{..., InsecureSkipVerify: true, ...}");
    const s = await src("go", [
      "package p",
      "var a = &tls.Config{InsecureSkipVerify: true}",
      "var b = &tls.Config{ServerName: n, InsecureSkipVerify: true, MinVersion: v}",
      "var c = &tls.Config{ServerName: n}",
    ].join("\n"));
    expect(findMatches(p.root, s, p.argWrapperTypes)).toHaveLength(2);
  });

  it("php: an array element matches inside a multi-element array", async () => {
    const p = await pat("php", "[..., 'verify' => false, ...]");
    const s = await src("php", "<?php\n$a = ['verify' => false];\n$b = ['timeout' => 5, 'verify' => false];\n$c = ['verify' => true];\n");
    expect(findMatches(p.root, s, p.argWrapperTypes)).toHaveLength(2);
  });

  it("python: a decorator between decorator ellipses, over a body of any length (Plan 8 Task 4)", async () => {
    const p = await pat("python", "@...\n@csrf_exempt\n@...\ndef $F(...):\n    ...");
    const s = await src("python", [
      "@csrf_exempt",
      "def a(request):",
      "    x = 1",
      "    return x",
      "",
      "@require_POST",
      "@csrf_exempt",
      "def b(request):",
      "    pass",
      "",
      "@login_required",
      "def c(request):",
      "    pass",
    ].join("\n"));
    expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.captures.get("F")!.text)).toEqual(["a", "b"]);
  });

  it("backtracking: captures from an abandoned split do not leak", async () => {
    const p = await pat("typescript", "g(..., $A, $A, ...)");
    const s = await src("typescript", "g(1, 2, 2, 3, 4); g(1, 2, 3);");
    const ms = findMatches(p.root, s, p.argWrapperTypes);
    expect(ms).toHaveLength(1);
    expect(ms[0].captures.get("A")!.text).toBe("2");
  });
});

describe("no-hardcoding ratchet (matcher.ts)", () => {
  it("quotes no grammar node types at all", async () => {
    const { readFile } = await import("node:fs/promises");
    const src = await readFile(new URL("../src/matcher.ts", import.meta.url), "utf8");
    // The wrapper node types ("value_argument", "argument") live in
    // kotlin.ts/csharp.ts and reach the matcher only through LanguageSupport.
    expect(src).not.toMatch(/["'`][a-z][a-z0-9]*(?:_[a-z0-9]+)+["'`]/);
    for (const q of ['"', "'", "`"]) {
      expect(src).not.toContain(`${q}argument${q}`);
      expect(src).not.toContain(`${q}value_argument${q}`);
    }
    // Ruby node types (spec §9.3): mostly single words, which the snake_case
    // catch-all above cannot see, so they are listed explicitly.
    for (const t of [
      "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
      "hash", "string", "constant", "regex", "heredoc_beginning", "element_reference",
    ]) {
      for (const q of ['"', "'", "`"])
        expect(src, `matcher.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
    }
  });
});

describe("source comments are skipped (Plan 8 Task 4)", () => {
  it("python: a trailing comment on a decorator line does not break the match", async () => {
    const p = await pat("python", "@...\n@csrf_exempt\n@...\ndef $F(...):\n    ...");
    const s = await src("python", "@csrf_exempt  # legacy form post\ndef a(request):\n    return 1\n");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes).map((m) => m.captures.get("F")!.text)).toEqual(["a"]);
  });

  it("typescript: comments between object properties and arguments are skipped", async () => {
    const p = await pat("typescript", "cors({ ..., origin: $O, ..., credentials: true, ... })");
    const s = await src("typescript", "app.use(cors({\n  origin: '*', // any\n  /* why */ credentials: true,\n}));");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)).toHaveLength(1);
  });

  it("java: both comment kinds are skipped inside an argument list", async () => {
    const p = await pat("java", "f($A, $B)");
    const s = await src("java", "class A { void m() { f(a, /* b */ c); f(a, // d\n c); } }");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)).toHaveLength(2);
  });

  it("the skip is OPT-IN: without the executor's list, a comment is an ordinary child", async () => {
    const p = await pat("java", "f($A, $B)");
    const s = await src("java", "class A { void m() { f(a, /* b */ c); } }");
    expect(findMatches(p.root, s, p.argWrapperTypes)).toHaveLength(0);
  });
});

describe("constraints steer the split between two ellipses (Plan 8 Task 6)", () => {
  it("an accept predicate rejects a split whose bindings fail, so a later element can bind", async () => {
    const p = await pat("typescript", "({ ..., $N: $V, ... })");
    const s = await src("typescript", 'const c = { user: "app", password: "hunter22", port: 5432 };');
    const accept = (c: Map<string, { text: string }>) => /^password$/.test(c.get("N")?.text ?? "password");
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, accept);
    expect(ms).toHaveLength(1);
    expect(ms[0].captures.get("N")!.text).toBe("password");
    expect(ms[0].captures.get("V")!.text).toBe('"hunter22"');
  });

  it("without an accept predicate the first split still wins (unchanged)", async () => {
    const p = await pat("typescript", "({ ..., $N: $V, ... })");
    const s = await src("typescript", 'const c = { user: "app", password: "hunter22" };');
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)[0].captures.get("N")!.text).toBe("user");
  });
});

describe("executor node-type aliases (Plan 8 Task 6)", () => {
  const JAVA = 'class A { private static final String API_KEY = "abcdefgh"; String TOKEN = "zzzzzzzz"; void m() { String password = "hunter22"; } }';
  it("java: a local-declaration pattern also matches a field declaration of the same shape", async () => {
    const p = await pat("java", "String $N = $V;");
    const s = await src("java", JAVA);
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases).map((m) => m.captures.get("N")!.text))
      .toEqual(["TOKEN", "password"]);
    const q = await pat("java", "private static final String $N = $V;");
    expect(findMatches(q.root, s, q.argWrapperTypes, q.commentTypes, undefined, q.typeAliases).map((m) => m.captures.get("N")!.text))
      .toEqual(["API_KEY"]);
  });
  it("the alias is OPT-IN: without the executor's map a field is not a local", async () => {
    const p = await pat("java", "String $N = $V;");
    const s = await src("java", JAVA);
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes).map((m) => m.captures.get("N")!.text)).toEqual(["password"]);
  });
});

describe("binary operators are compared (Plan 8 Task 6)", () => {
  it("typescript: `==` does not match `+`", async () => {
    const p = await pat("typescript", "$U.password == $X");
    const s = await src("typescript", 'a(user.password == input); b(user.password + "!"); c(user.password === input);');
    expect(findMatches(p.root, s).map((m) => m.node.text)).toEqual(["user.password == input"]);
  });
  it("java / go / csharp: the operator field decides", async () => {
    for (const [lang, code] of [
      ["java", "class A { void m() { f(a == b); f(a + b); } }"],
      ["go", "package p\nfunc m() { f(a == b); f(a + b) }"],
      ["csharp", "class A { void M() { F(a == b); F(a + b); } }"],
    ] as const) {
      const p = await pat(lang, "$A == $B");
      const s = await src(lang, code);
      expect(findMatches(p.root, s, p.argWrapperTypes).map((m) => m.node.text)).toEqual(["a == b"]);
    }
  });
});

describe("csharp field alias (Plan 8 Task 6)", () => {
  it("a local-declaration pattern with the same modifiers matches a field", async () => {
    const p = await pat("csharp", "private const string $N = $V;");
    const s = await src("csharp", 'class A { private const string ApiKey = "abcdefgh"; public const string Other = "x"; }');
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases).map((m) => m.captures.get("N")!.text))
      .toEqual(["ApiKey"]);
  });
});

describe("comparison operators in grammars without an `operator` field (Plan 8 final review)", () => {
  it("python: `==` does not match `is`, `!=`, `in` or `<`", async () => {
    const p = await pat("python", "$U.password == $X");
    const s = await src("python", "a(u.password == pw)\nb(u.password is None)\nc(u.password != pw)\nd(u.password in bl)\ne(u.password < pw)\n");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes).map((m) => m.node.text))
      .toEqual(["u.password == pw"]);
  });
  it("kotlin: `==` does not match `!=`", async () => {
    const p = await pat("kotlin", "$U.password == $X");
    const s = await src("kotlin", "fun f() { a(u.password == pw); b(u.password != pw) }");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes).map((m) => m.node.text))
      .toEqual(["u.password == pw"]);
  });
});

describe("statement-level ellipsis in every grammar's block (Plan 9 Task 1)", () => {
  const CASES: [Lang | "javascript", string, string][] = [
    ["typescript", "if ($C) { ...; }", "if (a) {}\nif (b) { x(); }\nif (c) { x(); y(); z(); }\n"],
    ["java", "if ($C) { ...; }", "class A { void m() { if (a) {} if (b) { x(); } if (c) { x(); y(); z(); } } }"],
    ["csharp", "if ($C) { ...; }", "class A { void M() { if (a) {} if (b) { x(); } if (c) { x(); y(); z(); } } }"],
    ["php", "if ($C) { ...; }", "<?php\nif ($a) {}\nif ($b) { x(); }\nif ($c) { x(); y(); z(); }\n"],
    ["go", "if $C { ... }", "package p\nfunc m() {\n\tif a {\n\t}\n\tif b {\n\t\tx()\n\t}\n\tif c {\n\t\tx()\n\t\ty()\n\t\tz()\n\t}\n}\n"],
    ["kotlin", "if ($C) { ... }", "fun m() { if (a) {}\n if (b) { x() }\n if (c) { x(); y(); z() } }"],
    ["python", "if $C:\n    ...", "if a:\n    pass\nif b:\n    x()\n    y()\n"],
  ];
  for (const [lang, pattern, code] of CASES) {
    it(`${lang}: \`...\` is zero-or-more statements`, async () => {
      const p = await pat(lang as Lang, pattern);
      const s = await src(lang as Lang, code);
      const n = lang === "python" ? 2 : 3;
      expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes)).toHaveLength(n);
    });
  }
});

describe("declaration-level patterns via fallback wrappers (Plan 9 Task 4)", () => {
  const fm = (p: Awaited<ReturnType<typeof pat>>, s: Awaited<ReturnType<typeof src>>) => findMatches(p.root, s, p.argWrapperTypes, p.commentTypes);
  const JAVA = [
    '@RestController @CrossOrigin(origins = "*") class A {',
    '  @CrossOrigin @GetMapping("/x") public String x() { return "x"; }',
    '  @CrossOrigin(origins = "https://ok.example") public String y() { return "y"; }',
    "}",
    "class T implements X509TrustManager {",
    "  @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {}",
    "  public void checkClientTrusted(X509Certificate[] c, String a) {}",
    "  public void checkServerTrusted(X509Certificate[] c, String a, Socket s) { verify(c); }",
    "}",
    "@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS) abstract class B {}",
  ].join("\n");
  it("java: a bare annotation pattern compiles and matches annotations anywhere", async () => {
    const s = await src("java", JAVA);
    expect(findMatches((await pat("java", '@CrossOrigin(origins = "*")')).root, s)).toHaveLength(1);
    expect(findMatches((await pat("java", "@CrossOrigin")).root, s)).toHaveLength(1);
    expect(findMatches((await pat("java", "@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)")).root, s)).toHaveLength(1);
  });
  it("java: a method-declaration pattern compiles; `@...` is a modifiers slot", async () => {
    const s = await src("java", JAVA);
    const p = await pat("java", "@... void checkServerTrusted($T1 $A, $T2 $B) throws $E {}");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)).toHaveLength(1);
    const q = await pat("java", "@... void checkServerTrusted($T1 $A, $T2 $B) {}");
    expect(findMatches(q.root, s, q.argWrapperTypes, q.commentTypes)).toHaveLength(0);
  });
  it("csharp: a bare attribute pattern compiles and matches", async () => {
    const s = await src("csharp", "[IgnoreAntiforgeryToken]\npublic class C : Controller { [HttpPost, IgnoreAntiforgeryToken] public IActionResult P() { return Ok(); } }");
    const p = await pat("csharp", "[IgnoreAntiforgeryToken]");
    expect(p).toBeTruthy();
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes).length).toBeGreaterThanOrEqual(1);
  });
  it("csharp: an argument-less attribute pattern is the ATTRIBUTE, not its bare name", async () => {
    const s = await src("csharp", "[IgnoreAntiforgeryToken(Order = 1)]\npublic class C : Controller { [HttpPost, IgnoreAntiforgeryToken] public IActionResult P() { return Ok(); } }");
    const p = await pat("csharp", "[IgnoreAntiforgeryToken]");
    expect(p.root.type).toBe("attribute");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)).toHaveLength(1);
  });
  it("kotlin: a bare annotation pattern compiles and matches", async () => {
    const s = await src("kotlin", '@CrossOrigin(origins = ["*"])\n@RestController\nclass A { @GetMapping("/x") fun x() = "x" }');
    const p = await pat("kotlin", '@CrossOrigin(origins = ["*"])');
    expect(p).toBeTruthy();
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)).toHaveLength(1);
  });
  it("java: `@...` also matches a declaration with NO annotations", async () => {
    const s = await src("java", "class T { public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {} }");
    const p = await pat("java", "@... void checkServerTrusted($T1 $A, $T2 $B) throws $E {}");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)).toHaveLength(1);
  });
  it("an empty pattern node matches a source node holding only comments", async () => {
    const s = await src("java", "class T { public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n  // trust everyone\n} }");
    const p = await pat("java", "@... void checkServerTrusted($T1 $A, $T2 $B) throws $E {}");
    expect(findMatches(p.root, s, p.argWrapperTypes, p.commentTypes)).toHaveLength(1);
    const k = await src("kotlin", "class Z { override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {\n  /* no-op */\n} }");
    const q = await pat("kotlin", "override fun checkServerTrusted($A: Array<X509Certificate>?, $B: String?) {}");
    expect(findMatches(q.root, k, q.argWrapperTypes, q.commentTypes)).toHaveLength(1);
    const r = await src("java", "class T { public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { verify(c); } }");
    expect(findMatches(p.root, r, p.argWrapperTypes, p.commentTypes)).toHaveLength(0);
  });
  it("an expression pattern still compiles through the primary path (fallbacks untouched)", async () => {
    const p = await pat("java", "$F.newInstance()");
    expect(p.root.type).toBe("method_invocation");
  });
});

describe("nested ellipsis wrappers (Plan 12 Task 8)", () => {
  it("kotlin: `@...` (annotation > user_type > sentinel) is an ellipsis over modifiers and parameter annotations", async () => {
    const p = await pat("kotlin", "@... fun $M(@... @RequestBody @... $P: $T): $RT { ... }");
    const s = await src("kotlin", [
      "class C {",
      '  @PostMapping("/u") fun a(@RequestBody user: User): User { return repo.save(user) }',
      '  @PostMapping("/v") fun b(@Valid @RequestBody dto: UserDto): User { return repo.save(User(dto.name)) }',
      '  @PostMapping("/w") fun c(@RequestBody @Valid u: User): User { return repo.save(u) }',
      '  @PostMapping("/x") fun d(@PathVariable id: Long): User { return repo.find(id) }',
      "}",
    ].join("\n"));
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes);
    expect(ms.map((m) => m.captures.get("P")!.text)).toEqual(["user", "dto", "u"]);
  });
  it("java: a parameter pattern `@... $T $P` also matches an unannotated parameter (modifiers holding only `@...`)", async () => {
    const p = await pat("java", "@... $RT $M(@... @RequestBody @... $T $P, @... $T2 $P2) { ... }");
    const s = await src("java", [
      "class C {",
      "  @PostMapping(\"/u\") public User a(@RequestBody User user, UserRepository repo) { return repo.save(user); }",
      "  @PostMapping(\"/v\") public User b(@RequestBody User user, @Autowired UserRepository repo) { return repo.save(user); }",
      "}",
    ].join("\n"));
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes);
    expect(ms.map((m) => m.captures.get("P2")!.text)).toEqual(["repo", "repo"]);
  });
});

describe("quoted metavariables and member-declaration patterns (Plan 12 Task 9)", () => {
  it("a leaf literal whose text is a quoted sentinel (go raw string `$X`) is a metavariable", async () => {
    const p = await pat("go", "f(`$X`)");
    const s = await src("go", "package p\nfunc g() { f(`json:\"a\"`); f(1) }\n");
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes);
    expect(ms.map((m) => m.captures.get("X")!.text)).toEqual(["`json:\"a\"`"]);
  });

  it("go: a tagged struct-field pattern compiles to a field_declaration and captures the tag", async () => {
    const p = await pat("go", "$F $T `$TAG`");
    expect(p.root.type).toBe("field_declaration");
    const s = await src("go", "package p\ntype U struct {\n\tPassword string `json:\"password\"`\n\tName string\n}\n");
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes);
    expect(ms.map((m) => `${m.captures.get("F")!.text} ${m.captures.get("TAG")!.text}`)).toEqual(["Password `json:\"password\"`"]);
  });

  it("csharp: an auto-property pattern compiles to a property_declaration and matches", async () => {
    const p = await pat("csharp", "public $T $F { get; set; }");
    expect(p.root.type).toBe("property_declaration");
    const s = await src("csharp", "class U {\n  public string Password { get; set; }\n  [JsonIgnore] public string Hash { get; set; }\n  public string Name { get; }\n}\n");
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes);
    expect(ms.map((m) => m.captures.get("F")!.text)).toEqual(["Password"]);
  });

  it("php: a class-property pattern compiles to a property_declaration and matches", async () => {
    const p = await pat("php", "protected $fillable = [..., 'password', ...];");
    expect(p.root.type).toBe("property_declaration");
    const s = await src("php", "<?php\nclass User extends Model {\n  protected $fillable = ['name', 'password', 'email'];\n  protected $hidden = ['remember_token'];\n}\n");
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes);
    expect(ms).toHaveLength(1);
  });
});

describe("go struct ellipsis (Plan 12 final review I8)", () => {
  it("a struct pattern whose body is `...` matches a struct of any fields", async () => {
    const p = await pat("go", "type $S struct { ... }");
    const s = await src("go", "package p\ntype A struct {\n\tX int\n\tY string\n}\ntype B struct{}\n");
    const ms = findMatches(p.root, s, p.argWrapperTypes, p.commentTypes, undefined, p.typeAliases, p.operatorTypes);
    expect(ms.map((m) => m.captures.get("S")!.text)).toEqual(["A", "B"]);
  });
});
