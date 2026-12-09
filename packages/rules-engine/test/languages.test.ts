import { describe, it, expect } from "vitest";
import { annotatedParams, bindingLeafNames, getLanguageSupport, paramBindings, selectChild, selectPath, unitNames, walk, type TsNode } from "@scanx-sec/rules-engine";
import { ParserPool } from "@scanx-sec/parser";

describe("executor extensions", () => {
  it("typescript executor carries the new spec fields", () => {
    const ts = getLanguageSupport("typescript")!;
    expect(ts.destructurePatternTypes).toContain("object_pattern");
    expect(ts.bindingIdentifierTypes).toContain("shorthand_property_identifier_pattern");
    expect(ts.literalNodeTypes).toContain("template_string");
    expect(ts.callSpecs[0].argsField).toBe("arguments");
    expect(ts.requireCalleeNames).toEqual(["require"]);
    // read-context sub-positions inside a destructuring pattern: the default
    // value side binds nothing, a computed key binds nothing at all
    expect(ts.patternReadSpecs.find((s) => s.types.includes("object_assignment_pattern"))?.field)
      .toBe("right");
    expect(ts.patternReadSpecs.find((s) => s.types.includes("computed_property_name"))?.field)
      .toBeUndefined();
  });
  it("typescript resolveImport probes relative specifiers only", () => {
    const ts = getLanguageSupport("typescript")!;
    const files = new Set(["src/app.ts", "src/lib/dao.js", "src/lib/index.ts"]);
    expect(ts.resolveImport("./lib/dao", "src/app.ts", files)).toBe("src/lib/dao.js");
    expect(ts.resolveImport("./lib", "src/app.ts", files)).toBe("src/lib/index.ts");
    expect(ts.resolveImport("express", "src/app.ts", files)).toBeNull();
    expect(ts.resolveImport("../nope", "src/app.ts", files)).toBeNull();
  });
  it("python executor degrades imports to opaque and carries specs", () => {
    const py = getLanguageSupport("python")!;
    expect(py.resolveImport("x", "a.py", new Set(["x.py"]))).toBeNull();
    expect(py.destructurePatternTypes).toContain("pattern_list");
    expect(py.patternReadSpecs[0].types).toContain("subscript");
  });

  it("java executor carries the spec fields verified against the real grammar", () => {
    const java = getLanguageSupport("java")!;
    expect(java.callSpecs).toEqual([
      { types: ["method_invocation"], calleeField: "name", argsField: "arguments" },
      { types: ["object_creation_expression"], calleeField: "type", argsField: "arguments" },
    ]);
    expect(java.literalNodeTypes).toContain("string_literal");
    expect(java.destructurePatternTypes).toEqual([]);
    expect(java.patternReadSpecs).toEqual([]);
    expect(java.paramsField).toBe("parameters");
    expect(java.functionNodeTypes).toEqual([
      "method_declaration", "constructor_declaration", "lambda_expression",
    ]);
  });

  it("java executor degrades imports to opaque (classpath-based, not file-path)", () => {
    const java = getLanguageSupport("java")!;
    expect(java.resolveImport("com.example.Foo", "a.java", new Set(["com/example/Foo.java"]))).toBeNull();
    expect(java.resolveImport("./Foo", "a.java", new Set(["Foo.java"]))).toBeNull();
  });

  it("java variable_declarator has direct name/value fields in the real grammar (no hop)", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("java", "class A { void m(){ String x = f(); } }");
    expect(tree).not.toBeNull();
    let declarator: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "variable_declarator") declarator = n; });
    expect(declarator).not.toBeNull();
    const name = declarator!.childForFieldName("name");
    const value = declarator!.childForFieldName("value");
    expect(name).not.toBeNull();
    expect(name!.type).toBe("identifier");
    expect(name!.text).toBe("x");
    expect(value).not.toBeNull();
    expect(value!.type).toBe("method_invocation");
    tree!.delete();
    pool.dispose();
  });

  it("java callSpecs and paramsField fields exist in the real grammar (method_invocation, object_creation_expression, method_declaration)", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse(
      "java",
      'class A { void m(int a, int b) { Runtime.getRuntime().exec(y); new URL(u); } }',
    );
    expect(tree).not.toBeNull();

    let invocation: TsNode | null = null;
    let creation: TsNode | null = null;
    let method: TsNode | null = null;
    walk(tree!.rootNode, (n) => {
      // outermost method_invocation is `Runtime.getRuntime().exec(y)`
      if (n.type === "method_invocation" && !invocation) invocation = n;
      if (n.type === "object_creation_expression") creation = n;
      if (n.type === "method_declaration") method = n;
    });

    expect(invocation).not.toBeNull();
    expect(invocation!.childForFieldName("name")).not.toBeNull();
    expect(invocation!.childForFieldName("name")!.type).toBe("identifier");
    expect(invocation!.childForFieldName("name")!.text).toBe("exec");
    expect(invocation!.childForFieldName("arguments")).not.toBeNull();
    expect(invocation!.childForFieldName("arguments")!.type).toBe("argument_list");

    expect(creation).not.toBeNull();
    expect(creation!.childForFieldName("type")).not.toBeNull();
    expect(creation!.childForFieldName("type")!.text).toBe("URL");
    expect(creation!.childForFieldName("arguments")).not.toBeNull();
    expect(creation!.childForFieldName("arguments")!.type).toBe("argument_list");

    expect(method).not.toBeNull();
    expect(method!.childForFieldName("parameters")).not.toBeNull();
    expect(method!.childForFieldName("parameters")!.type).toBe("formal_parameters");

    tree!.delete();
    pool.dispose();
  });

  it("java paramAnnotationSpec matches the real grammar for BOTH annotation forms, and a method-level annotation seeds nothing", async () => {
    // The shapes this pins, from a live probe (task-4-report.md):
    //   `@RequestParam String q`      -> formal_parameter > modifiers > marker_annotation[name]
    //   `@RequestParam("n") String n` -> formal_parameter > modifiers > annotation[name, arguments]
    //   `String other`                -> formal_parameter with no modifiers child at all
    //   `@RequestMapping("/x")` on the METHOD -> method_declaration > modifiers,
    //      a SIBLING of formal_parameters, therefore out of every parameter's subtree.
    const java = getLanguageSupport("java")!;
    expect(java.paramAnnotationSpec).toEqual({
      annotationNodeTypes: ["marker_annotation", "annotation"],
      nameSelector: "name",
    });

    const pool = new ParserPool();
    const tree = (await pool.parse(
      "java",
      [
        "class C {",
        '  @RequestMapping("/x")',
        '  public String h(@RequestParam String q, @RequestParam("n") String n, String other,',
        '                  @PathVariable(value = "id") Long id) { return q; }',
        "}",
      ].join("\n"),
    ))!;
    let method: TsNode | null = null;
    walk(tree.rootNode, (n) => { if (n.type === "method_declaration" && !method) method = n; });

    const annotated = annotatedParams(method!, "java");
    expect(annotated.map((p) => ({ i: p.paramIndex, a: p.annotations, n: p.names }))).toEqual([
      { i: 0, a: ["RequestParam"], n: ["q"] },   // marker_annotation
      { i: 1, a: ["RequestParam"], n: ["n"] },   // annotation with a string argument
      // index 2 (`String other`) is absent: unannotated parameters are not reported
      { i: 3, a: ["PathVariable"], n: ["id"] },  // annotation with a named argument
    ]);
    // DISCRIMINATING NEGATIVE: the method's own @RequestMapping is nowhere in
    // any parameter's annotation set.
    expect(annotated.flatMap((p) => p.annotations)).not.toContain("RequestMapping");

    // The annotation's own name leaf is an `identifier` in this grammar, the
    // same type a parameter name has — so it must not read as a bound name.
    expect(paramBindings(method!, "java").map((b) => b.name)).toEqual(["q", "n", "other", "id"]);

    tree.delete();
    pool.dispose();
  });

  it("annotatedParams is empty for a language whose executor declares no paramAnnotationSpec", async () => {
    const pool = new ParserPool();
    const tree = (await pool.parse("python", ["def h(a, b):", "    return a", ""].join("\n")))!;
    let fn: TsNode | null = null;
    walk(tree.rootNode, (n) => { if (n.type === "function_definition" && !fn) fn = n; });
    expect(getLanguageSupport("python")!.paramAnnotationSpec).toBeUndefined();
    expect(annotatedParams(fn!, "python")).toEqual([]);
    tree.delete();
    pool.dispose();
  });

  it("go executor carries the spec fields verified against the real grammar", () => {
    const go = getLanguageSupport("go")!;
    expect(go.functionNodeTypes).toEqual([
      "function_declaration", "method_declaration", "func_literal",
    ]);
    expect(go.identifierNodeTypes).toEqual(["identifier", "field_identifier"]);
    expect(go.assignmentSpecs).toEqual([
      { types: ["short_var_declaration"], lhs: "left", rhs: "right", declares: true },
      { types: ["assignment_statement"], lhs: "left", rhs: "right" },
      { types: ["var_spec"], lhs: "name", rhs: "value", declares: true },
    ]);
    expect(go.destructurePatternTypes).toEqual(["expression_list"]);
    expect(go.bindingIdentifierTypes).toEqual(["identifier"]);
    expect(go.patternReadSpecs).toEqual([
      { types: ["index_expression", "selector_expression"] },
      { types: ["parameter_declaration", "variadic_parameter_declaration"], field: "type" },
    ]);
    expect(go.literalNodeTypes).toContain("interpreted_string_literal");
    expect(go.literalNodeTypes).toContain("rune_literal");
    expect(go.paramsField).toBe("parameters");
    expect(go.callSpecs).toEqual([
      { types: ["call_expression"], calleeField: "function", argsField: "arguments" },
    ]);
    expect(go.importSpecs).toEqual([]);
    expect(go.requireCalleeNames).toEqual([]);
    // go is the first language to need one; the others must stay without it,
    // so compilePattern's behaviour for them is byte-identical. (php also
    // needs one — see the php describe block below — so it is deliberately
    // excluded from the "must stay without it" list.)
    expect(go.patternWrapper).toBeDefined();
    for (const id of ["typescript", "python", "java"] as const)
      expect(getLanguageSupport(id)!.patternWrapper).toBeUndefined();
  });

  it("go executor degrades imports to opaque (package paths, not file paths)", () => {
    const go = getLanguageSupport("go")!;
    expect(go.resolveImport("os/exec", "a.go", new Set(["os/exec.go"]))).toBeNull();
    expect(go.resolveImport("./helper", "a.go", new Set(["helper.go"]))).toBeNull();
  });

  it("go assignment/call/param fields exist in the real grammar, and expression_list binds every target", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse(
      "go",
      [
        "package p",
        "func f(a string, b int) {",
        '\tx := r.FormValue("q")',
        "\tc, d := g()",
        "\ty = h()",
        "\tvar z = k()",
        "\tm[i] = v",
        "\to.fld = v",
        "\texec.Command(x)",
        "}",
      ].join("\n"),
    );
    expect(tree).not.toBeNull();

    const byType = new Map<string, TsNode[]>();
    walk(tree!.rootNode, (n) => {
      const list = byType.get(n.type) ?? [];
      list.push(n);
      byType.set(n.type, list);
    });
    const first = (t: string): TsNode => {
      const n = byType.get(t)?.[0];
      expect(n, `grammar produced no ${t}`).toBeDefined();
      return n!;
    };

    // short_var_declaration: BOTH sides are expression_list, single-target included.
    const shorts = byType.get("short_var_declaration")!;
    expect(shorts).toHaveLength(2);
    const single = shorts[0].childForFieldName("left")!;
    expect(single.type).toBe("expression_list");
    expect(shorts[0].childForFieldName("right")!.type).toBe("expression_list");
    expect(bindingLeafNames(single, "go")).toEqual(["x"]);

    // the brief's binding probe: `c, d := g()` must bind BOTH names.
    const multi = shorts[1].childForFieldName("left")!;
    expect(multi.type).toBe("expression_list");
    expect(bindingLeafNames(multi, "go")).toEqual(["c", "d"]);

    // assignment_statement: same left/right fields.
    const assign = first("assignment_statement");
    expect(assign.childForFieldName("left")!.type).toBe("expression_list");
    expect(assign.childForFieldName("right")!.type).toBe("expression_list");

    // var_spec: `name` is a DIRECT identifier, `value` an expression_list.
    const varSpec = first("var_spec");
    expect(varSpec.childForFieldName("name")!.type).toBe("identifier");
    expect(varSpec.childForFieldName("value")!.type).toBe("expression_list");

    // read-context targets bind nothing (so a clean RHS cannot clear m/o).
    const indexed = byType.get("assignment_statement")!.find(
      (n) => n.childForFieldName("left")!.namedChildren[0].type === "index_expression",
    )!;
    expect(bindingLeafNames(indexed.childForFieldName("left")!, "go")).toEqual([]);
    const selected = byType.get("assignment_statement")!.find(
      (n) => n.childForFieldName("left")!.namedChildren[0].type === "selector_expression",
    )!;
    expect(bindingLeafNames(selected.childForFieldName("left")!, "go")).toEqual([]);

    // call + params fields.
    const call = byType.get("call_expression")!.find((n) => n.text === "exec.Command(x)")!;
    expect(call.childForFieldName("function")!.type).toBe("selector_expression");
    expect(call.childForFieldName("arguments")!.type).toBe("argument_list");
    const fn = first("function_declaration");
    expect(fn.childForFieldName("parameters")!.type).toBe("parameter_list");

    tree!.delete();
    pool.dispose();
  });

  it("go func_literal and method_declaration carry parameters under the same field", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse(
      "go",
      "package p\ntype T struct{}\nfunc (t *T) M(a string) {}\nfunc o() { f := func(q string) {}; _ = f }",
    );
    expect(tree).not.toBeNull();
    let method: TsNode | null = null;
    let literal: TsNode | null = null;
    walk(tree!.rootNode, (n) => {
      if (n.type === "method_declaration") method = n;
      if (n.type === "func_literal") literal = n;
    });
    expect(method).not.toBeNull();
    expect(method!.childForFieldName("parameters")!.type).toBe("parameter_list");
    // a method's name is a field_identifier, hence identifierNodeTypes carries it
    expect(method!.childForFieldName("name")!.type).toBe("field_identifier");
    expect(literal).not.toBeNull();
    expect(literal!.childForFieldName("parameters")!.type).toBe("parameter_list");
    tree!.delete();
    pool.dispose();
  });

  it("go parameter types are read context: a func-typed parameter's inner name does not bind", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse(
      "go",
      "package p\nfunc f(a, b string, g func(x int), xs ...string) {}",
    );
    expect(tree).not.toBeNull();
    let fn: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "function_declaration") fn = n; });
    const params = fn!.childForFieldName("parameters")!.namedChildren;

    // multi-name declarations still bind EVERY name (only the `type` field is excluded)
    expect(params[0].type).toBe("parameter_declaration");
    expect(bindingLeafNames(params[0], "go")).toEqual(["a", "b"]);

    // a func-typed parameter nests a parameter_list inside its TYPE; `x` is a
    // parameter of that function type, not of f, so it must not bind here.
    expect(params[1].childForFieldName("type")!.type).toBe("function_type");
    expect(bindingLeafNames(params[1], "go")).toEqual(["g"]);

    expect(params[2].type).toBe("variadic_parameter_declaration");
    expect(bindingLeafNames(params[2], "go")).toEqual(["xs"]);

    // and via the engine's own parameter-binding path, not just the leaf helper
    expect(paramBindings(fn!, "go")).toEqual([
      { name: "a", paramIndex: 0 }, { name: "b", paramIndex: 0 },
      { name: "g", paramIndex: 1 },
      { name: "xs", paramIndex: 2 },
    ]);

    tree!.delete();
    pool.dispose();
  });
});

describe("php executor", () => {
  it("php executor carries the spec fields verified against the real grammar", () => {
    const php = getLanguageSupport("php")!;
    expect(php.functionNodeTypes).toEqual([
      "function_definition", "method_declaration",
      "anonymous_function_creation_expression", "arrow_function",
    ]);
    expect(php.identifierNodeTypes).toEqual(["name", "variable_name"]);
    expect(php.assignmentSpecs).toEqual([
      { types: ["assignment_expression"], lhs: "left", rhs: "right", declares: true },
    ]);
    // list_literal: genuine multi-name destructuring (`list($a,$b)`/`[$a,$b]`).
    // variable_name: a targeted fix, not a grammar fact — see php.ts's long
    // comment. Without it, taint propagation through the single most common
    // php idiom (`$id = $_GET['id']; ...; sink($id);`) silently breaks: the
    // assignment binds the tainted map under "$id" (lhs.text, WITH the $
    // sigil, since variable_name is never itself a leaf) while every later
    // read of $id is keyed by the engine's language-neutral leaf index under
    // "id" (no $, the inner `name` child) — a permanent mismatch. Listing
    // "variable_name" here routes a plain assignment target through the same
    // bindingLeafNames descent destructuring already uses, landing on the
    // same "id" leaf a read would find.
    expect(php.destructurePatternTypes).toEqual(["list_literal", "variable_name"]);
    expect(php.bindingIdentifierTypes).toEqual(["variable_name", "name"]);
    expect(php.patternReadSpecs).toEqual([]);
    expect(php.literalNodeTypes).toEqual([
      "string", "encapsed_string", "integer", "float", "boolean", "null", "heredoc",
    ]);
    expect(php.paramsField).toBe("parameters");
    expect(php.callSpecs).toEqual([
      { types: ["function_call_expression"], calleeField: "function", argsField: "arguments" },
      { types: ["member_call_expression"], calleeField: "name", argsField: "arguments" },
    ]);
    expect(php.importSpecs).toEqual([]);
    expect(php.requireCalleeNames).toEqual([]);
    expect(php.patternWrapper).toBeDefined();
  });

  it("php resolveImport is the shared relativeResolver, probing .php", () => {
    const php = getLanguageSupport("php")!;
    const files = new Set(["src/app.php", "src/lib/dao.php"]);
    expect(php.resolveImport("./lib/dao", "src/app.php", files)).toBe("src/lib/dao.php");
    expect(php.resolveImport("./lib/dao.php", "src/app.php", files)).toBe("src/lib/dao.php");
    expect(php.resolveImport("dao", "src/app.php", files)).toBeNull(); // not relative: opaque
    expect(php.resolveImport("../../etc/passwd", "src/app.php", files)).toBeNull(); // escapes root
  });

  it("$x = $_GET['a']; live-parses to assignment_expression[left=variable_name, right=subscript_expression]", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("php" as never, "<?php\n$x = $_GET['a'];\n");
    expect(tree).not.toBeNull();
    let assign: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "assignment_expression") assign = n; });
    expect(assign).not.toBeNull();
    const lhs = assign!.childForFieldName("left")!;
    const rhs = assign!.childForFieldName("right")!;
    expect(lhs.type).toBe("variable_name");
    expect(rhs.type).toBe("subscript_expression");
    tree!.delete();
    pool.dispose();
  });

  it("php variable_name leaf text includes the $, but its inner 'name' leaf does not", async () => {
    // The grammar fact behind the destructurePatternTypes fix above: verified
    // directly against real parse output, not asserted from the executor
    // config.
    const pool = new ParserPool();
    const tree = await pool.parse("php" as never, "<?php\n$cmd = 1;\n");
    expect(tree).not.toBeNull();
    let varName: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "variable_name") varName = n; });
    expect(varName).not.toBeNull();
    expect(varName!.text).toBe("$cmd");
    expect(varName!.namedChildCount).toBe(1);
    expect(varName!.namedChildren[0].type).toBe("name");
    expect(varName!.namedChildren[0].text).toBe("cmd"); // no $
    tree!.delete();
    pool.dispose();
  });

  it("php.cmd-injection-shaped taint (source -> intermediate variable -> sink) actually propagates", async () => {
    // End-to-end regression pin for the destructurePatternTypes fix: without
    // it this reports zero findings (verified during development — see
    // task-7-report.md).
    const { parseRuleFile } = await import("@scanx-sec/rules-engine");
    const { RuleEngine } = await import("../src/runner.js");
    const yaml = [
      "rules:",
      "  - id: t.php-taint-sanity",
      "    severity: critical",
      "    languages: [php]",
      "    message: m",
      "    taint:",
      "      sources: [{ pattern: \"$_GET[$X]\" }]",
      "      sinks: [{ pattern: \"system($DATA)\" }]",
    ].join("\n");
    const { pack, errors } = parseRuleFile(yaml, "t.yaml");
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    const pool = new ParserPool();
    const engine = new RuleEngine(pool);
    const src = "<?php\n$cmd = $_GET['c'];\nsystem($cmd);\n";
    const findings = await engine.runRules(pack!.rules, new Map(), "a.php", "php" as never, src, () => {});
    expect(findings).toHaveLength(1);
    engine.dispose();
    pool.dispose();
  });

  it("member_call_expression fields: object/name/arguments, verified against a real method call", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("php" as never, "<?php\n$db->query($a);\n");
    expect(tree).not.toBeNull();
    let call: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "member_call_expression") call = n; });
    expect(call).not.toBeNull();
    expect(call!.childForFieldName("object")!.type).toBe("variable_name");
    expect(call!.childForFieldName("name")!.type).toBe("name");
    expect(call!.childForFieldName("arguments")!.type).toBe("arguments");
    tree!.delete();
    pool.dispose();
  });

  it("formal_parameters carries variable_name-named params under field 'parameters'", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("php" as never, "<?php\nfunction f($a, $b) { return $a; }\n");
    expect(tree).not.toBeNull();
    let fn: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "function_definition") fn = n; });
    expect(fn).not.toBeNull();
    const params = fn!.childForFieldName("parameters")!;
    expect(params.type).toBe("formal_parameters");
    expect(paramBindings(fn!, "php")).toEqual([
      { name: "a", paramIndex: 0 }, { name: "b", paramIndex: 1 },
    ]);
    tree!.delete();
    pool.dispose();
  });
});

describe("csharp executor", () => {
  it("csharp executor carries the spec fields verified against the real grammar", () => {
    const cs = getLanguageSupport("csharp")!;
    // "cs" (the extension) is not a LanguageId at all — only "csharp" is
    // (packages/parser/src/languages.ts) — so it cannot appear in `ids`.
    expect(cs.ids).toEqual(["csharp"]);
    expect(cs.functionNodeTypes).toEqual([
      "method_declaration", "constructor_declaration", "local_function_statement",
      "lambda_expression", "anonymous_method_expression",
    ]);
    expect(cs.identifierNodeTypes).toEqual(["identifier"]);
    // variable_declarator is present again (Task 11 retrofit). Task 9 had to
    // drop it: neither it nor equals_value_clause exposes ANY field in this
    // grammar (still true — pinned by the live-parse test below), and
    // AssignmentSpec could then only address a child by field name. With
    // ChildSelector it is expressible positionally / by child type, so the
    // `var x = ...` hop is live. THIS ASSERTION IS THE ONE Task 9 test the
    // retrofit legitimately updates.
    expect(cs.assignmentSpecs).toEqual([
      { types: ["assignment_expression"], lhs: "left", rhs: "right" },
      { types: ["variable_declarator"], lhs: { namedIndex: 0 }, rhs: { childType: "equals_value_clause" }, declares: true },
    ]);
    expect(cs.destructurePatternTypes).toEqual(["tuple_pattern"]);
    expect(cs.bindingIdentifierTypes).toEqual(["identifier"]);
    // equals_value_clause's whole subtree is read context (a parameter
    // default value must not be bound as a parameter name — see the
    // live-parse test below).
    expect(cs.patternReadSpecs).toEqual([{ types: ["equals_value_clause"] }]);
    // interpolated_string_expression is deliberately NOT a literal (see
    // csharp.ts's comment and the interpolation live-parse test below).
    expect(cs.literalNodeTypes).toEqual([
      "string_literal", "verbatim_string_literal", "integer_literal", "real_literal",
      "boolean_literal", "null_literal", "character_literal",
    ]);
    expect(cs.literalNodeTypes).not.toContain("interpolated_string_expression");
    expect(cs.paramsField).toBe("parameters");
    expect(cs.callSpecs).toEqual([
      { types: ["invocation_expression"], calleeField: "function", argsField: "arguments" },
      { types: ["object_creation_expression"], calleeField: "type", argsField: "arguments" },
    ]);
    expect(cs.importSpecs).toEqual([]);
    expect(cs.requireCalleeNames).toEqual([]);
    expect(cs.patternWrapper).toBeDefined();
  });

  it("csharp resolveImport degrades to opaque (namespace-based, not file-path)", () => {
    const cs = getLanguageSupport("csharp")!;
    expect(cs.resolveImport("System.Data.SqlClient", "a.cs", new Set(["a.cs"]))).toBeNull();
    expect(cs.resolveImport("./Foo", "a.cs", new Set(["Foo.cs"]))).toBeNull();
  });

  it("variable_declarator and equals_value_clause carry NO fields at all in the real grammar", async () => {
    // The grammar-reality check the brief asked for (Task 3's java answer was
    // a direct field, no hop; C# needs neither — confirmed independently).
    const pool = new ParserPool();
    const tree = await pool.parse("csharp", "class A { void M(){ var x = 1; } }");
    expect(tree).not.toBeNull();
    let declarator: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "variable_declarator") declarator = n; });
    expect(declarator).not.toBeNull();
    expect(declarator!.childForFieldName("name")).toBeNull();
    expect(declarator!.childForFieldName("value")).toBeNull();
    expect(declarator!.namedChildren.map((c) => c.type)).toEqual(["identifier", "equals_value_clause"]);
    const evc = declarator!.namedChildren[1]!;
    expect(evc.childForFieldName("value")).toBeNull();
    expect(evc.namedChildren.map((c) => c.type)).toEqual(["integer_literal"]);
    tree!.delete();
    pool.dispose();
  });

  it("assignment_expression has direct left/right fields in the real grammar", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("csharp", "class A { void M(string s){ s = \"x\"; } }");
    expect(tree).not.toBeNull();
    let assign: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "assignment_expression") assign = n; });
    expect(assign).not.toBeNull();
    expect(assign!.childForFieldName("left")!.type).toBe("identifier");
    expect(assign!.childForFieldName("right")!.type).toBe("string_literal");
    tree!.delete();
    pool.dispose();
  });

  it("a parameter's default value does not leak into paramBindings (equals_value_clause is read context)", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse(
      "csharp",
      "class A { void M(string s = DEFAULT_S, int n = 5) { } }",
    );
    expect(tree).not.toBeNull();
    let method: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "method_declaration") method = n; });
    expect(method).not.toBeNull();
    expect(paramBindings(method!, "csharp")).toEqual([
      { name: "s", paramIndex: 0 }, { name: "n", paramIndex: 1 },
    ]);
    tree!.delete();
    pool.dispose();
  });

  it("invocation_expression / object_creation_expression / element_access_expression fields exist in the real grammar", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse(
      "csharp",
      'class A { void M(string s){ Process.Start(s); new SqlCommand(s); var v = Request.QueryString["id"]; } }',
    );
    expect(tree).not.toBeNull();

    let invocation: TsNode | null = null;
    let creation: TsNode | null = null;
    let access: TsNode | null = null;
    walk(tree!.rootNode, (n) => {
      if (n.type === "invocation_expression" && !invocation) invocation = n;
      if (n.type === "object_creation_expression") creation = n;
      if (n.type === "element_access_expression") access = n;
    });

    expect(invocation).not.toBeNull();
    expect(invocation!.childForFieldName("function")!.type).toBe("member_access_expression");
    expect(invocation!.childForFieldName("arguments")!.type).toBe("argument_list");

    expect(creation).not.toBeNull();
    expect(creation!.childForFieldName("type")!.type).toBe("identifier");
    expect(creation!.childForFieldName("type")!.text).toBe("SqlCommand");
    expect(creation!.childForFieldName("arguments")!.type).toBe("argument_list");

    expect(access).not.toBeNull();
    expect(access!.childForFieldName("expression")!.type).toBe("member_access_expression");
    expect(access!.childForFieldName("subscript")!.type).toBe("bracketed_argument_list");

    tree!.delete();
    pool.dispose();
  });

  it("an interpolated string's interpolation child is a real, visible identifier leaf (propagation is unaffected by literalNodeTypes)", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse(
      "csharp",
      'class A { void M(string id){ string q; q = $"SELECT {id} FROM t"; } }',
    );
    expect(tree).not.toBeNull();
    let interp: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "interpolated_string_expression") interp = n; });
    expect(interp).not.toBeNull();
    const interpolation = interp!.namedChildren.find((c) => c.type === "interpolation");
    expect(interpolation).toBeDefined();
    expect(interpolation!.namedChildren).toHaveLength(1);
    expect(interpolation!.namedChildren[0]!.type).toBe("identifier");
    expect(interpolation!.namedChildren[0]!.text).toBe("id");
    tree!.delete();
    pool.dispose();
  });

  it("interpolated-string taint actually propagates end to end (source -> interpolation -> assignment hop -> sink)", async () => {
    const { parseRuleFile } = await import("@scanx-sec/rules-engine");
    const { RuleEngine } = await import("../src/runner.js");
    const yaml = [
      "rules:",
      "  - id: t.cs-interp-sanity",
      "    severity: critical",
      "    languages: [csharp]",
      "    message: m",
      "    taint:",
      "      sources: [{ pattern: \"Request.QueryString[$X]\" }]",
      "      sinks: [{ pattern: \"new SqlCommand($DATA)\" }]",
    ].join("\n");
    const { pack, errors } = parseRuleFile(yaml, "t.yaml");
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    const pool = new ParserPool();
    const engine = new RuleEngine(pool);
    const src = [
      "class A {",
      "  void M(SqlConnection conn) {",
      "    string id; id = Request.QueryString[\"id\"];",
      "    string q; q = $\"SELECT {id} FROM t\";",
      "    new SqlCommand(q);",
      "  }",
      "}",
    ].join("\n");
    const findings = await engine.runRules(pack!.rules, new Map(), "a.cs", "csharp" as never, src, () => {});
    expect(findings).toHaveLength(1);
    engine.dispose();
    pool.dispose();
  });

  // ----------------------------------------------------------------------
  // Task 11: the variable_declarator retrofit (ChildSelector)
  // ----------------------------------------------------------------------

  /** Runs a one-rule csharp taint pack over `src`, returning the findings. */
  async function csTaint(yamlLines: string[], src: string) {
    const { parseRuleFile } = await import("@scanx-sec/rules-engine");
    const { RuleEngine } = await import("../src/runner.js");
    const { pack, errors } = parseRuleFile(yamlLines.join("\n"), "t.yaml");
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    const pool = new ParserPool();
    const engine = new RuleEngine(pool);
    const findings = await engine.runRules(
      pack!.rules, new Map(), "a.cs", "csharp" as never, src, () => {},
    );
    engine.dispose();
    pool.dispose();
    return findings;
  }

  const CS_SQL_RULE = [
    "rules:",
    "  - id: t.cs-var-hop",
    "    severity: critical",
    "    languages: [csharp]",
    "    message: m",
    "    taint:",
    "      sources: [{ pattern: \"Request.QueryString[$X]\" }]",
    "      sinks: [{ pattern: \"new SqlCommand($DATA)\" }]",
  ];

  it("a var-declared local now carries taint across the hop (Task 9's RED case)", async () => {
    // EXACTLY the flow Task 9 could not follow (no field on variable_declarator,
    // so no AssignmentSpec could be written for it) and Task 10 found blocking
    // the WebGoat.NET flow. Live proof the retrofit works end to end.
    const findings = await csTaint(CS_SQL_RULE, [
      "class A {",
      "  void M() {",
      "    var id = Request.QueryString[\"id\"];",
      "    new SqlCommand(id);",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toHaveLength(1);
    // The trace hop renders the ASSIGNMENT node, so no bare `= ...` fragment leaks.
    const snippets = findings[0]!.trace!.map((t) => t.snippet);
    expect(snippets).toContain("id = Request.QueryString[\"id\"]");
    expect(snippets.some((s) => s.startsWith("="))).toBe(false);
  });

  it("a var-declared local with a CLEAN initializer does not reach the sink", async () => {
    const findings = await csTaint(CS_SQL_RULE, [
      "class A {",
      "  void M() {",
      "    var id = \"literal\";",
      "    new SqlCommand(id);",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toEqual([]);
  });

  it("a declarator with NO initializer is skipped, so it cannot clear an existing taint", async () => {
    // `{ childType: "equals_value_clause" }` returns null here, so the taint
    // walk skips the node entirely — the reason rhs is addressed by child TYPE
    // rather than by index.
    const findings = await csTaint(CS_SQL_RULE, [
      "class A {",
      "  void M() {",
      "    string id; id = Request.QueryString[\"id\"];",
      "    string id2;",
      "    new SqlCommand(id);",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toHaveLength(1);
  });

  it("a tuple deconstruction binds BOTH names, with the documented field-insensitive over-taint", async () => {
    // destructurePatternTypes: ["tuple_pattern"] goes LIVE with the retrofit
    // (it is only consulted for a MATCHED assignmentSpec's lhs). Pinning ACTUAL
    // behaviour: the whole right-hand side's taint lands on EVERY bound name,
    // so the clean second element `b` reports too. That is the field-insensitive
    // over-taint taint.ts documents for destructuring generally, not a csharp
    // quirk — recorded here rather than silently accepted.
    const findings = await csTaint(CS_SQL_RULE, [
      "class A {",
      "  void M() {",
      "    var (a, b) = Split(Request.QueryString[\"id\"]);",
      "    new SqlCommand(a);",
      "    new SqlCommand(b);",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toHaveLength(2);
  });

  it("a tuple deconstruction with a fully clean right-hand side taints neither name", async () => {
    const findings = await csTaint(CS_SQL_RULE, [
      "class A {",
      "  void M() {",
      "    var (a, b) = Split(\"literal\");",
      "    new SqlCommand(a);",
      "    new SqlCommand(b);",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toEqual([]);
  });

  it("var (a, b) = ... really produces a tuple_pattern LHS under the declarator", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("csharp", "class A { void M(){ var (a, b) = T(); } }");
    let declarator: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "variable_declarator") declarator = n; });
    expect(declarator).not.toBeNull();
    expect(declarator!.namedChildren.map((c) => c.type)).toEqual(["tuple_pattern", "equals_value_clause"]);
    expect(bindingLeafNames(declarator!.namedChildren[0]!, "csharp")).toEqual(["a", "b"]);
    tree!.delete();
    pool.dispose();
  });
});

describe("kotlin executor", () => {
  it("kotlin executor carries the spec fields verified against the real grammar", () => {
    const kt = getLanguageSupport("kotlin")!;
    // "kt"/"kts" are EXTENSIONS in detectLanguage's map, not LanguageIds.
    expect(kt.ids).toEqual(["kotlin"]);
    expect(kt.functionNodeTypes).toEqual([
      "function_declaration", "lambda_literal", "anonymous_function",
    ]);
    expect(kt.identifierNodeTypes).toEqual(["simple_identifier", "interpolated_identifier"]);
    // No field names exist in this grammar AT ALL (pinned by the inventory
    // test below), so every selector here is positional / by child type.
    expect(kt.assignmentSpecs).toEqual([
      { types: ["property_declaration"], lhs: { childType: "variable_declaration" }, rhs: { namedIndex: -1 }, declares: true },
      { types: ["property_declaration"], lhs: { childType: "multi_variable_declaration" }, rhs: { namedIndex: -1 }, declares: true },
      { types: ["assignment"], lhs: { namedIndex: 0 }, rhs: { namedIndex: 1 } },
    ]);
    expect(kt.destructurePatternTypes).toEqual(["variable_declaration", "multi_variable_declaration"]);
    expect(kt.bindingIdentifierTypes).toEqual(["simple_identifier"]);
    expect(kt.patternReadSpecs).toEqual([]);
    // "null_literal" is absent on purpose: `null` is an ANONYMOUS token in this
    // grammar (pinned below), so no entry could ever match it.
    expect(kt.literalNodeTypes).toEqual([
      "string_literal", "integer_literal", "real_literal", "boolean_literal",
      "character_literal", "long_literal",
    ]);
    // FLIPPED in Plan 5 Task 2 (was `expect(kt.callSpecs).toEqual([])`, a Task
    // 11-era DROP-RULING). No field names exist and a call's argument list is
    // two levels down, so a single ChildSelector could not reach it — a
    // SelectorPath can, so kotlin now has a real CallSpec and a real
    // paramsField, and with them the interprocedural half of the analysis.
    expect(kt.callSpecs).toEqual([
      {
        types: ["call_expression"],
        calleeField: { namedIndex: 0 },
        argsField: [{ childType: "call_suffix" }, { childType: "value_arguments" }],
      },
    ]);
    // NEW (this field was never asserted for kotlin, because until now its
    // value was inert): `paramsField` used to be the field name "parameters",
    // which this grammar does not define, so paramBindings always returned [].
    // It is now the by-child-type selector that actually resolves.
    expect(kt.paramsField).toEqual({ childType: "function_value_parameters" });
    // NEW in Plan 5 Task 2, and required for any of the above to LINK: with no
    // "name" field in the grammar, unitNames would summarize every kotlin
    // function anonymously. kotlin is the ONLY executor that declares this —
    // the others must stay without it, so unitNames is byte-identical for them
    // (a blanket fallback would name a TS `x => f(x)` arrow after its
    // parameter; see the field's doc comment).
    expect(kt.unitNameSelector).toEqual({ childType: "simple_identifier" });
    for (const id of ["typescript", "python", "java", "go", "php", "csharp"] as const)
      expect(getLanguageSupport(id)!.unitNameSelector).toBeUndefined();
    expect(kt.importSpecs).toEqual([]);
    expect(kt.requireCalleeNames).toEqual([]);
    // No pattern wrapper: kotlin pattern text parses standalone to the same
    // node type real code produces (pinned by the live match test below).
    expect(kt.patternWrapper).toBeUndefined();
  });

  it("kotlin resolveImport degrades to opaque (package-based, not file-path)", () => {
    const kt = getLanguageSupport("kotlin")!;
    expect(kt.resolveImport("android.content.Intent", "a.kt", new Set(["a.kt"]))).toBeNull();
    expect(kt.resolveImport("./Foo", "a.kt", new Set(["Foo.kt"]))).toBeNull();
  });

  it("tree-sitter-kotlin defines NO field names at all (the fact ChildSelector exists for)", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("kotlin", "class A { fun m(a: String) { val x = f() } }");
    expect(tree).not.toBeNull();
    // Enumerated over the whole grammar's field-id space, not just the ids a
    // particular node uses: the set really is empty.
    const lang = (tree as unknown as { language: { fieldNameForId(i: number): string | null } }).language;
    const fields: string[] = [];
    for (let i = 0; i < 128; i++) {
      const name = lang.fieldNameForId(i);
      if (name) fields.push(name);
    }
    expect(fields).toEqual([]);
    // ...so the brief's guessed field names all miss, on every node type.
    let decl: TsNode | null = null;
    let fn: TsNode | null = null;
    let call: TsNode | null = null;
    walk(tree!.rootNode, (n) => {
      if (n.type === "property_declaration") decl = n;
      if (n.type === "function_declaration") fn = n;
      if (n.type === "call_expression") call = n;
    });
    // NOTE the shape of the miss: web-tree-sitter answers null for a field a
    // node merely lacks (csharp's variable_declarator, above), but UNDEFINED
    // for a field name the grammar never defines — which is every name here.
    // selectChild normalises both to null.
    for (const [node, field] of [
      [decl!, "left"], [decl!, "right"], [fn!, "parameters"],
      [call!, "function"], [call!, "arguments"],
    ] as [TsNode, string][]) {
      expect(node.childForFieldName(field) ?? null).toBeNull();
      expect(selectChild(node, field)).toBeNull();
    }
    tree!.delete();
    pool.dispose();
  });

  it("property_declaration / assignment have the positional shapes the executor addresses", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("kotlin", [
      "class A {",
      "  private val p = f()",         // modifiers FIRST: why rhs is a negative index
      "  fun m() {",
      "    val x = g()",
      "    val y: String = h()",       // the annotation lives INSIDE variable_declaration
      "    var z: String",             // no initializer at all
      "    val (a, b) = pair",
      "    z = k()",
      "  }",
      "}",
    ].join("\n"));
    expect(tree).not.toBeNull();
    const byText = new Map<string, TsNode>();
    walk(tree!.rootNode, (n) => {
      if (n.type === "property_declaration" || n.type === "assignment") byText.set(n.text, n);
    });

    const plain = byText.get("val x = g()")!;
    expect(plain.namedChildren.map((c) => c.type))
      .toEqual(["binding_pattern_kind", "variable_declaration", "call_expression"]);

    const modified = byText.get("private val p = f()")!;
    expect(modified.namedChildren.map((c) => c.type))
      .toEqual(["modifiers", "binding_pattern_kind", "variable_declaration", "call_expression"]);
    // The initializer is at index 3 here and 2 above — only a from-the-end
    // index addresses both.
    expect(selectChild(modified, { namedIndex: -1 })!.text).toBe("f()");
    expect(selectChild(plain, { namedIndex: -1 })!.text).toBe("g()");

    const typed = byText.get("val y: String = h()")!;
    const typedLhs = selectChild(typed, { childType: "variable_declaration" })!;
    expect(typedLhs.text).toBe("y: String"); // raw text is NOT a usable name...
    expect(bindingLeafNames(typedLhs, "kotlin")).toEqual(["y"]); // ...which is why it is a destructure type

    const uninit = byText.get("var z: String")!;
    // No initializer: the last named child IS the lhs, so the hop is a no-op
    // (the name's own taint is read and written back), never a wrong binding.
    expect(selectChild(uninit, { namedIndex: -1 })!.type).toBe("variable_declaration");

    const destructure = byText.get("val (a, b) = pair")!;
    expect(selectChild(destructure, { childType: "multi_variable_declaration" })).not.toBeNull();
    expect(selectChild(destructure, { childType: "variable_declaration" })).toBeNull();
    expect(bindingLeafNames(
      selectChild(destructure, { childType: "multi_variable_declaration" })!, "kotlin",
    )).toEqual(["a", "b"]);
    expect(selectChild(destructure, { namedIndex: -1 })!.text).toBe("pair");

    const assign = byText.get("z = k()")!;
    expect(selectChild(assign, { namedIndex: 0 })!.type).toBe("directly_assignable_expression");
    expect(selectChild(assign, { namedIndex: 1 })!.text).toBe("k()");

    tree!.delete();
    pool.dispose();
  });

  it("a kotlin string template exposes the interpolated name as a real leaf; `null` is anonymous", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("kotlin", 'fun m() {\n  val q = "SELECT $id"\n  val e = null\n}\n');
    expect(tree).not.toBeNull();
    let template: TsNode | null = null;
    walk(tree!.rootNode, (n) => { if (n.type === "string_literal" && !template) template = n; });
    expect(template).not.toBeNull();
    // ONE node type for plain and templated strings alike (unlike C#, which
    // gives an interpolated string its own type) — see kotlin.ts.
    expect(template!.namedChildren.map((c) => c.type)).toEqual(["string_content", "interpolated_identifier"]);
    const interp = template!.namedChildren[1]!;
    expect(interp.namedChildCount).toBe(0); // a LEAF, so leaf-text taint propagation sees it
    expect(interp.text).toBe("id");
    // `null` never appears as a named child, so no literalNodeTypes entry could match it.
    const nulls: string[] = [];
    walk(tree!.rootNode, (n) => { if (n.text === "null") nulls.push(n.type); });
    expect(nulls).toEqual([]);
    tree!.delete();
    pool.dispose();
  });

  it("kotlin pattern text needs no wrapper: it matches real in-class code (discriminating probe)", async () => {
    const { compilePattern, findMatches } = await import("@scanx-sec/rules-engine");
    const pool = new ParserPool();
    const src = [
      "class A {",
      "  fun m(intent: Intent, db: SQLiteDatabase, webView: WebView) {",
      "    val cmd = intent.getStringExtra(\"c\")",
      "    Runtime.getRuntime().exec(cmd)",
      "    db.rawQuery(\"SELECT\", null)",
      "    db.execSQL(\"DELETE\")",
      "    webView.loadUrl(intent.data)",
      "    webView.evaluateJavascript(cmd, null)",
      "    MessageDigest.getInstance(\"MD5\")",
      "    single(cmd)",
      "  }",
      "}",
    ].join("\n");
    const tree = await pool.parse("kotlin", src);
    expect(tree).not.toBeNull();
    for (const pattern of [
      "Runtime.getRuntime().exec($DATA)",
      "$DB.rawQuery($DATA, ...)",
      "$DB.execSQL($DATA)",
      "$WV.loadUrl($DATA)",
      "$WV.evaluateJavascript($DATA, ...)",
      "intent.getStringExtra($X)",
      "intent.data",                        // bare property access, no call
      'MessageDigest.getInstance("MD5")',   // literal-argument equality
      "single($DATA)",                      // DISCRIMINATING: single-argument sink
    ]) {
      const cp = await compilePattern(pool, "kotlin", pattern);
      expect(cp, `pattern ${pattern} must compile`).not.toBeNull();
      // Compiling is NOT the evidence (Task 5's lesson) — matching real
      // in-a-class-in-a-function source is.
      // The wrapper list is what gives `...` its zero-or-more meaning in a
      // wrapping grammar (Task 1): passing it here is how the real scan calls
      // findMatches, so this probe exercises the same path production does.
      expect(
        findMatches(cp!.root, tree!.rootNode, cp!.argWrapperTypes),
        `pattern ${pattern} must match real code`,
      ).toHaveLength(1);
      cp!.holdTree.delete();
    }
    tree!.delete();
    pool.dispose();
  });

  /** Runs a one-rule kotlin taint pack over `src`, returning the findings. */
  async function ktTaint(sink: string, src: string) {
    const { parseRuleFile } = await import("@scanx-sec/rules-engine");
    const { RuleEngine } = await import("../src/runner.js");
    const { pack, errors } = parseRuleFile([
      "rules:",
      "  - id: t.kt-hop",
      "    severity: critical",
      "    languages: [kotlin]",
      "    message: m",
      "    taint:",
      "      sources: [{ pattern: \"intent.getStringExtra($X)\" }]",
      `      sinks: [{ pattern: "${sink}" }]`,
    ].join("\n"), "t.yaml");
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    const pool = new ParserPool();
    const engine = new RuleEngine(pool);
    const findings = await engine.runRules(
      pack!.rules, new Map(), "a.kt", "kotlin" as never, src, () => {},
    );
    engine.dispose();
    pool.dispose();
    return findings;
  }

  const SINK = "Runtime.getRuntime().exec($DATA)";

  it("a val hop carries taint, in plain, TYPE-ANNOTATED and MODIFIER-bearing forms", async () => {
    for (const decl of [
      "    val cmd = intent.getStringExtra(\"c\")",
      "    val cmd: String = intent.getStringExtra(\"c\")",
    ]) {
      const findings = await ktTaint(SINK, [
        "class A {",
        "  fun m(intent: Intent) {",
        decl,
        "    Runtime.getRuntime().exec(cmd)",
        "  }",
        "}",
      ].join("\n"));
      expect(findings, decl).toHaveLength(1);
    }
    // A property with a modifier puts `modifiers` FIRST; the negative rhs index
    // is what keeps the hop working there. The sink is in a method, and taint
    // is keyed by name within the enclosing (file-root) unit.
    const modified = await ktTaint(SINK, [
      "class A {",
      "  private val cmd = intent.getStringExtra(\"c\")",
      "  fun m() {",
      "    Runtime.getRuntime().exec(cmd)",
      "  }",
      "}",
    ].join("\n"));
    expect(modified).toHaveLength(1);
  });

  it("taint reaches through a kotlin string template, and a clean value does not", async () => {
    const vulnerable = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    val cmd = intent.getStringExtra(\"c\")",
      "    val line = \"sh -c $cmd\"",
      "    Runtime.getRuntime().exec(line)",
      "  }",
      "}",
    ].join("\n"));
    expect(vulnerable).toHaveLength(1);

    const clean = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    val line = \"ls -l\"",
      "    Runtime.getRuntime().exec(line)",
      "  }",
      "}",
    ].join("\n"));
    expect(clean).toEqual([]);
  });

  it("a plain `assignment` hop carries taint too, and a clean reassignment clears it", async () => {
    const vulnerable = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    var cmd: String",
      "    cmd = intent.getStringExtra(\"c\")",
      "    Runtime.getRuntime().exec(cmd)",
      "  }",
      "}",
    ].join("\n"));
    expect(vulnerable).toHaveLength(1);

    const cleared = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    var cmd = intent.getStringExtra(\"c\")",
      "    cmd = \"ls\"",
      "    Runtime.getRuntime().exec(cmd)",
      "  }",
      "}",
    ].join("\n"));
    expect(cleared).toEqual([]);
  });

  // --- fix round: the self-assignment guard (taint.ts) and the null residual ---

  it("a no-initializer declaration cannot fabricate taint from its TYPE annotation", async () => {
    // REPRODUCED FP (review finding). `var cmd: String` has no right-hand side,
    // so kotlin's from-the-end rhs selector resolves to the declaration itself:
    // lhs === rhs. Without the self-assignment guard in propagateUnit, that one
    // subtree is read as BOTH the bound name (`cmd`) and a taint-carrying leaf
    // set (which includes the type annotation `String`), so a tainted name that
    // merely SPELLS the type would flow into `cmd`. Guarded: 0 findings.
    const findings = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    val String = intent.getStringExtra(\"c\")",
      "    var cmd: String",
      "    Runtime.getRuntime().exec(cmd)",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toEqual([]);
  });

  it("a bare redeclaration in a SECOND function cannot re-propagate a stale taint", async () => {
    // REPRODUCED FP (review finding), the cross-function form of the same bug.
    // Taint is keyed by identifier text within a unit and the file ROOT is a
    // unit, so the taint on `String` from `m` is still live when `n`'s
    // annotated declaration is walked. Without the guard, `var cmd: String?`
    // self-assigns and drags that stale taint onto `cmd`, reporting a second,
    // bogus finding. Guarded: exactly ONE finding, the genuine one in `m`.
    const findings = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    val String = intent.getStringExtra(\"c\")",
      "    Runtime.getRuntime().exec(String)",
      "  }",
      "  fun n() {",
      "    var cmd: String? = null",
      "    Runtime.getRuntime().exec(cmd)",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.startLine).toBe(4); // the sink in `m`, not the one in `n`
  });

  it("KNOWN PINNED RESIDUAL: `x = null` does not clear taint in kotlin", async () => {
    // This asserts the CURRENT, KNOWN-WRONG behaviour on purpose (review
    // ruling: accept and document for v1). `null` is an ANONYMOUS token in
    // this grammar, so `cmd = null` has only one named child, the rhs selector
    // resolves to nothing, and the taint walk skips the node instead of
    // clearing `cmd` — leaving a false positive. Clearing on a missing rhs
    // instead would flip csharp's pinned bare-declaration behaviour (`string
    // id2;` must not clear an unrelated name), so the fix needs the executor
    // to tell "no right-hand side" from "anonymous right-hand side"; deferred
    // to Plan 5. If this test starts failing with 0 findings, the residual has
    // been fixed — delete it and the note in kotlin.ts.
    const findings = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    var cmd = intent.getStringExtra(\"c\")",
      "    cmd = null",
      "    Runtime.getRuntime().exec(cmd)",
      "  }",
      "}",
    ].join("\n"));
    expect(findings).toHaveLength(1);
  });

  it("a destructuring `val (a, b)` binds both names, with the documented field-insensitive over-taint", async () => {
    const findings = await ktTaint(SINK, [
      "class A {",
      "  fun m(intent: Intent) {",
      "    val (a, b) = split(intent.getStringExtra(\"c\"))",
      "    Runtime.getRuntime().exec(a)",
      "    Runtime.getRuntime().exec(b)",
      "  }",
      "}",
    ].join("\n"));
    // Both, not one: the whole right-hand side's taint lands on every bound
    // name — the same field-insensitivity csharp's tuple_pattern shows.
    expect(findings).toHaveLength(2);
  });

  // --- Plan 5 Task 2: SelectorPath unlocks kotlin's call/param reach --------

  it("the callSpecs/paramsField selector paths resolve against the real grammar", async () => {
    const pool = new ParserPool();
    const src = [
      "class A {",
      "  fun m(db: SQLiteDatabase, list: List<String>) {",
      "    db.rawQuery(q, null)",       // method call: callee is a navigation_expression
      "    findUser(user)",             // plain call: callee is a bare simple_identifier
      "    noArgs()",                   // empty list: value_arguments is a LEAF "()"
      "    list.forEach { x -> g(x) }", // trailing lambda: NO value_arguments at all
      "  }",
      "}",
    ].join("\n");
    const tree = await pool.parse("kotlin", src);
    const kt = getLanguageSupport("kotlin")!;
    const cs = kt.callSpecs[0]!;
    const byText = new Map<string, TsNode>();
    walk(tree!.rootNode, (n) => { if (cs.types.includes(n.type)) byText.set(n.text, n); });

    const method = byText.get("db.rawQuery(q, null)")!;
    expect(selectPath(method, cs.calleeField)!.text).toBe("db.rawQuery");
    expect(selectPath(method, cs.argsField)!.namedChildren.map((c) => c.text)).toEqual(["q", "null"]);

    const plain = byText.get("findUser(user)")!;
    expect(selectPath(plain, cs.calleeField)!.text).toBe("findUser");
    expect(selectPath(plain, cs.argsField)!.namedChildren.map((c) => c.text)).toEqual(["user"]);

    // An empty argument list IS reachable — it is just a value_arguments leaf,
    // so the walk resolves it and finds no arguments to taint.
    const empty = byText.get("noArgs()")!;
    expect(selectPath(empty, cs.argsField)!.namedChildCount).toBe(0);

    // DOCUMENTED FALSE NEGATIVE: a trailing-lambda call's call_suffix holds an
    // `annotated_lambda` INSTEAD of a value_arguments, so the path breaks at
    // its second step and the call contributes no argument summary at all.
    const lambdaCall = byText.get("list.forEach { x -> g(x) }")!;
    expect(selectPath(lambdaCall, cs.calleeField)!.text).toBe("list.forEach");
    expect(selectPath(lambdaCall, cs.argsField)).toBeNull();

    tree!.delete();
    pool.dispose();
  });

  it("paramBindings binds kotlin parameters at their positional indices through the path", async () => {
    const pool = new ParserPool();
    const tree = await pool.parse("kotlin", [
      "class A {",
      "  fun two(user: String, other: Int): String { return user }",
      "  fun none() {}",
      "  fun withDefault(a: String, b: String = \"x\", c: Int) {}",
      "  val lam = { z: Int -> z }",
      "}",
    ].join("\n"));
    const byName = new Map<string, TsNode>();
    let lambda: TsNode | null = null;
    walk(tree!.rootNode, (n) => {
      if (n.type === "function_declaration") byName.set(n.namedChildren[0]!.text, n);
      if (n.type === "lambda_literal") lambda = n;
    });
    // The type annotation is a type_identifier, not a simple_identifier, so
    // only the names bind — and they bind at their own positions.
    expect(paramBindings(byName.get("two")!, "kotlin"))
      .toEqual([{ name: "user", paramIndex: 0 }, { name: "other", paramIndex: 1 }]);
    // An empty parameter list is a LEAF `()`: reachable, and binds nothing.
    expect(paramBindings(byName.get("none")!, "kotlin")).toEqual([]);
    // The name side of the same no-fields problem: without unitNameSelector a
    // function_declaration is ANONYMOUS and the linker can never resolve a
    // call to it. A lambda has no simple_identifier child of its own, so the
    // selector yields nothing for it — but unitNames' pre-existing
    // assignment-parent rule still names `val lam = { ... }` after its
    // variable, exactly as it names a TS `const f = () => {}`.
    expect(unitNames(byName.get("two")!, "kotlin")).toEqual(["two"]);
    expect(unitNames(lambda!, "kotlin")).toEqual(["lam"]);
    // ACCEPTED BEST-EFFORT INDEXING, the parameter-side twin of summary.ts's
    // documented argument-index caveat: a DEFAULT VALUE is a SIBLING of the
    // parameter inside function_value_parameters, so it consumes an index and
    // every later parameter shifts. `c` is source-level parameter 2 but binds
    // at 3. Pinned so the imprecision is visible rather than surprising.
    expect(paramBindings(byName.get("withDefault")!, "kotlin"))
      .toEqual([{ name: "a", paramIndex: 0 }, { name: "b", paramIndex: 1 }, { name: "c", paramIndex: 3 }]);
    // A lambda names its parameters `lambda_parameters`, not
    // function_value_parameters, so the single paramsField path misses it: an
    // accepted FN (a lambda is rarely the callee a name index can resolve).
    expect(lambda).not.toBeNull();
    expect(paramBindings(lambda!, "kotlin")).toEqual([]);
    tree!.delete();
    pool.dispose();
  });

  it("unitNames never applies the declared unitNameSelector to the file root unit", async () => {
    // functionUnits (ast.ts) pushes the file ROOT itself as a unit. kotlin's
    // simple_identifier selector, run unguarded, finds this bare leading
    // identifier statement as the root's OWN first named child and names the
    // whole file "foo" — a real hazard Plan 5 Task 2's review traced: summary.ts
    // (~:506) pushes that flow-less-but-named summary into the linker's byName
    // index, and a second unit named "foo" anywhere makes any real call to
    // "foo" 2-candidate ambiguous, so resolve() returns null and the link is
    // silently dropped. The root must never take the declared selector.
    const pool = new ParserPool();
    const tree = await pool.parse("kotlin", "foo\nclass A { fun m() {} }");
    const root = tree!.rootNode;
    expect(unitNames(root, "kotlin")).toEqual([]);
    // The guard must not over-reach: a real, non-root unit still resolves its
    // name from the declared selector exactly as before.
    let m: TsNode | null = null;
    walk(root, (n) => { if (n.type === "function_declaration") m = n; });
    expect(unitNames(m!, "kotlin")).toEqual(["m"]);
    tree!.delete();
    pool.dispose();
  });

  /** Analyzes each kotlin file with the shared hop rule, then links the facts. */
  async function ktLinked(sink: string, files: { file: string; src: string }[]) {
    const { parseRuleFile, linkAcrossFiles } = await import("@scanx-sec/rules-engine");
    const { RuleEngine } = await import("../src/runner.js");
    const { pack, errors } = parseRuleFile([
      "rules:",
      "  - id: t.kt-inter",
      "    severity: critical",
      "    languages: [kotlin]",
      "    message: m",
      "    taint:",
      "      sources: [{ pattern: \"intent.getStringExtra($X)\" }]",
      `      sinks: [{ pattern: "${sink}" }]`,
    ].join("\n"), "t.yaml");
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    const pool = new ParserPool();
    const engine = new RuleEngine(pool);
    const facts = [];
    const findings = [];
    for (const f of files) {
      const out = await engine.analyzeFile(
        pack!.rules, new Map(), f.file, "kotlin" as never, f.src, () => {},
      );
      facts.push(out.facts);
      findings.push(...out.findings);
    }
    const linked = linkAcrossFiles(pack!.rules, facts, () => {});
    engine.dispose();
    pool.dispose();
    return { findings, linked, facts };
  }

  const RAW_QUERY_SINK = "$DB.rawQuery($DATA, ...)";

  it("a caller's tainted argument reaches a callee parameter's sink (same-file link)", async () => {
    // The shape kotlin could not express at all before selector paths: the
    // source and the sink are in DIFFERENT functions, joined by the linker's
    // unique-name index on a plain call's callee name. The caller's local and
    // the callee's parameter are deliberately spelled DIFFERENTLY, so the
    // engine's documented "taint is keyed by identifier text, and the file
    // root is itself a unit" name sharing cannot fake the result: the only way
    // this reports is through the call.
    const { findings, linked, facts } = await ktLinked(RAW_QUERY_SINK, [{
      file: "app/A.kt",
      src: [
        "class A {",
        "  fun onCreate(intent: Intent) {",
        "    val raw = intent.getStringExtra(\"user\")",
        "    findUser(raw)",
        "  }",
        "  fun findUser(name: String) {",
        "    db.rawQuery(\"SELECT * FROM u WHERE n = '\" + name + \"'\", null)",
        "  }",
        "}",
      ].join("\n"),
    }]);
    // Nothing intraprocedural fires: neither function contains both halves.
    expect(findings).toEqual([]);
    // The caller half is a seed keyed on the PLAIN call's name...
    expect(facts[0]!.seeds.map((s) => `${s.calleeName}#${s.argIndex}`)).toContain("findUser#0");
    // ...and the callee half is a param-to-sink summary flow.
    const callee = facts[0]!.summaries.find((s) => s.names.includes("findUser"))!;
    expect(callee.flows.some((f) => f.kind === "to-sink" && f.paramIndex === 0)).toBe(true);
    // Joined, they are one interprocedural finding at the sink.
    expect(linked).toHaveLength(1);
    expect(linked[0]!.file).toBe("app/A.kt");
    expect(linked[0]!.startLine).toBe(7);
    expect(linked[0]!.metadata?.interprocedural).toBe(true);
    expect(linked[0]!.trace!.map((t) => t.note)).toEqual([
      "source", "assignment to raw", "argument 0 of findUser",
      "call findUser", "param name", "sink",
    ]);
  });

  it("the same flow links ACROSS FILES, and the callee name of a method call is its LAST identifier leaf", async () => {
    // calleeName (taint.ts) walks the callee subtree and takes the LAST
    // identifier leaf, so a navigation_expression callee `db.rawQuery` keys on
    // "rawQuery", not "db" — the method name, which is what a callee summary
    // is named by. Kotlin's import specifiers are package names and resolve to
    // nothing, so this link rides the UNIQUE-NAME index alone.
    const { linked, facts } = await ktLinked(RAW_QUERY_SINK, [
      {
        file: "app/LoginActivity.kt",
        src: [
          "class LoginActivity {",
          "  fun onCreate(intent: Intent) {",
          // the source's own literal argument is spelled differently from the
          // local it taints: taint is keyed by LEAF TEXT, so a literal whose
          // content equalled the tainted name would itself look tainted (the
          // documented leaf-text imprecision) and add a second, noise seed.
          "    val raw = intent.getStringExtra(\"u\")",
          "    helper.findUser(raw)",
          "  }",
          "}",
        ].join("\n"),
      },
      {
        file: "app/QueryHelper.kt",
        src: [
          "class QueryHelper {",
          "  fun findUser(name: String) {",
          "    db.rawQuery(\"SELECT * FROM u WHERE n = '\" + name + \"'\", null)",
          "  }",
          "}",
        ].join("\n"),
      },
    ]);
    // The METHOD name, not the receiver: that is the leaf the index keys on.
    expect(facts[0]!.seeds.map((s) => s.calleeName)).toEqual(["findUser"]);
    expect(linked).toHaveLength(1);
    expect(linked[0]!.file).toBe("app/QueryHelper.kt");
    expect(linked[0]!.trace![0]!.file).toBe("app/LoginActivity.kt");
  });

  it("a trailing-lambda call contributes no argument seed (documented FN)", async () => {
    const { facts } = await ktLinked(RAW_QUERY_SINK, [{
      file: "app/A.kt",
      src: [
        "class A {",
        "  fun onCreate(intent: Intent) {",
        "    val user = intent.getStringExtra(\"user\")",
        "    runIt { findUser(user) }",
        "  }",
        "}",
      ].join("\n"),
    }]);
    // `runIt { ... }` has an annotated_lambda where value_arguments would be,
    // so the argsField path misses and the call is skipped entirely. The
    // ORDINARY call nested inside the lambda body still seeds.
    expect(facts[0]!.seeds.map((s) => s.calleeName)).not.toContain("runIt");
    expect(facts[0]!.seeds.map((s) => s.calleeName)).toContain("findUser");
  });

  it("a bare leading identifier at another file's root no longer blocks the real cross-file link (root unitNameSelector guard)", async () => {
    // The recall-restoring proof for the root-unit name guard (ast.ts
    // unitNames). Before the guard, app/A.kt's file ROOT — a unit in its own
    // right (functionUnits pushes it) — picked up the bare leading identifier
    // "helper" as its OWN name via kotlin's declared unitNameSelector, so the
    // linker's byName index held TWO "helper" entries for this rule: the
    // (flow-less) root of A.kt and the real `fun helper` in Helper.kt.
    // kotlin's resolveImport is always opaque-null (pinned elsewhere in this
    // file), so narrowing by import never rescues the call, and the real
    // target is silently dropped either by ambiguity or by the caller-file
    // candidate winning over the true callee. Caller-local and callee-param
    // names are deliberately spelled differently, and the source literal
    // ("u") is spelled differently from either, so nothing here can fake a
    // result outside the call itself (same hazard-avoidance as the other
    // cross-file test above).
    const { linked } = await ktLinked(RAW_QUERY_SINK, [
      {
        file: "app/A.kt",
        src: [
          "helper",
          "class A {",
          "  fun onCreate(intent: Intent) {",
          "    val raw = intent.getStringExtra(\"u\")",
          "    helper(raw)",
          "  }",
          "}",
        ].join("\n"),
      },
      {
        file: "app/Helper.kt",
        src: [
          "class Helper {",
          "  fun helper(name: String) {",
          "    db.rawQuery(\"SELECT * FROM u WHERE n = '\" + name + \"'\", null)",
          "  }",
          "}",
        ].join("\n"),
      },
    ]);
    expect(linked).toHaveLength(1);
    expect(linked[0]!.file).toBe("app/Helper.kt");
    expect(linked[0]!.trace![0]!.file).toBe("app/A.kt");
  });
});

describe("ruby executor", () => {
  const pool = new ParserPool();
  const parseRb = async (src: string): Promise<TsNode> => {
    const tree = await pool.parse("ruby", src);
    expect(tree, src).not.toBeNull();
    expect(tree!.rootNode.hasError(), src).toBe(false);
    return tree!.rootNode as unknown as TsNode;
  };
  const firstOf = (root: TsNode, type: string): TsNode => {
    let hit: TsNode | null = null;
    walk(root, (n) => { if (!hit && n.type === type) hit = n; });
    expect(hit, `no ${type}`).not.toBeNull();
    return hit!;
  };

  it("carries exactly the Phase-1 fields of spec §6.1", () => {
    const rb = getLanguageSupport("ruby")!;
    expect(rb).not.toBeNull();
    expect(rb.ids).toEqual(["ruby"]);
    expect(rb.functionNodeTypes).toEqual(["method", "singleton_method", "lambda", "block", "do_block"]);
    expect(rb.identifierNodeTypes).toEqual(["identifier", "constant", "instance_variable", "class_variable", "global_variable"]);
    expect(rb.assignmentSpecs).toEqual([
      { types: ["assignment", "operator_assignment"], lhs: "left", rhs: "right" },
      { types: ["for"], lhs: "pattern", rhs: "value" },
      // E2 (spec §6.2): block parameters hold what the receiver holds
      { types: ["call"], lhs: ["block", "parameters"], rhs: "receiver" },
    ]);
    // A Ruby block shares its outer locals: nothing DECLARES (spec §6.1).
    expect(rb.assignmentSpecs.every((s) => s.declares === undefined)).toBe(true);
    // Task 8a P1: def / class / module bodies are scope gates; non-locals cross.
    expect(rb.scopeGates!.types).toEqual(["method", "singleton_method", "class", "module", "singleton_class"]);
    for (const n of ["@x", "@@x", "$x", "$PROGRAM_NAME", "CMD", "Foo"]) expect(rb.scopeGates!.crosses!.test(n), n).toBe(true);
    for (const n of ["x", "_x", "cmd"]) expect(rb.scopeGates!.crosses!.test(n), n).toBe(false);
    expect(rb.destructurePatternTypes).toEqual([
      "left_assignment_list", "destructured_left_assignment", "rest_assignment", "destructured_parameter",
      "block_parameters",
    ]);
    expect(rb.bindingIdentifierTypes).toEqual(["identifier", "instance_variable", "class_variable", "global_variable", "constant"]);
    expect(rb.patternReadSpecs).toEqual([
      { types: ["optional_parameter", "keyword_parameter"], field: "value" },
      { types: ["call", "element_reference", "scope_resolution"] },
    ]);
    expect(rb.literalNodeTypes).toEqual([
      "string", "chained_string", "simple_symbol", "delimited_symbol", "hash_key_symbol", "integer", "float",
      "rational", "complex", "character", "true", "false", "nil", "regex", "string_array", "symbol_array",
      "heredoc_beginning",
    ]);
    expect(rb.literalNodeTypes).not.toContain("subshell");
    expect(rb.paramsField).toBe("parameters");
    expect(rb.callSpecs).toEqual([{ types: ["call"], calleeField: "method", argsField: "arguments" }]);
    // Task 8a P2: a call's method name is never a variable read.
    expect(rb.nameOnlyChildren).toEqual([{ types: ["call"], field: "method" }]);
    // Task 8a P3: a pattern may leave out a call's trailing block.
    expect(rb.omittableChildren).toEqual([
      { types: ["call"], field: "block" },
      // an ellipsis-only argument list also matches a call with no arguments
      { types: ["call"], field: "arguments", ifEllipsis: true },
    ]);
    expect(rb.commentTypes).toEqual(["comment"]);
    const nvp = rb.nonValuePositions!;
    expect(nvp.fields).toEqual([{ types: ["conditional"], field: "condition" }]);
    expect(nvp.operators).toEqual([
      { types: ["binary"], operatorField: "operator", operators: ["==", "!=", "<", ">", "<=", ">=", "<=>", "===", "=~", "!~"] },
      { types: ["unary"], operatorField: "operator", operators: ["!", "not"] },
    ]);
    expect(nvp.booleanCalls!.test("present?")).toBe(true);
    expect(nvp.booleanCalls!.test("present")).toBe(false);
    for (const s of ["size", "length", "count", "bytesize"]) expect(nvp.sizeCalls!.test(s)).toBe(true);
    expect(nvp.sizeCalls!.test("sizes")).toBe(false);
    expect(nvp.receiverField).toBe("receiver");
    expect(rb.valueShapes).toEqual({ function: ["lambda", "block", "do_block"] });
    expect(rb.importSpecs).toEqual([]);
    expect(rb.requireCalleeNames).toEqual(["require_relative"]);
    expect(rb.metavarSigilCollides).toBe(true);
    expect(rb.declarationWrappers).toHaveLength(1);
    // Omitted on purpose (spec §6.1).
    expect(rb.memberAccessTypes).toBeUndefined();
    expect(rb.patternWrapper).toBeUndefined();
    expect(rb.argWrapperTypes).toBeUndefined();
    expect(rb.metavarSigilRetry).toBeUndefined();
    expect(rb.callSummaries).toBeUndefined();
    expect(rb.routeSpecs).toBeUndefined();
    expect(rb.handlerDecorations).toBeUndefined();
    expect(rb.receiverTypes).toBeUndefined();
    expect(rb.unitNameSelector).toBeUndefined();
    expect(rb.arity).toBeUndefined();
    expect(rb.operatorNodeTypes).toBeUndefined();
    expect(rb.nodeTypeAliases).toBeUndefined();
  });

  it("testFilePattern matches rspec / minitest names only", () => {
    const re = getLanguageSupport("ruby")!.testFilePattern!;
    for (const f of ["user_spec.rb", "user_test.rb", "test_user.rb"]) expect(re.test(f), f).toBe(true);
    for (const f of ["user.rb", "spec_helper.rb", "user_spec.rb.bak", "testing.rb", "user_spec.py"]) expect(re.test(f), f).toBe(false);
  });

  it("every node type the executor names exists in the grammar (hasNodeType)", async () => {
    const rb = getLanguageSupport("ruby")!;
    const nvp = rb.nonValuePositions!;
    const named = new Set<string>([
      ...rb.functionNodeTypes, ...rb.identifierNodeTypes,
      ...rb.assignmentSpecs.flatMap((s) => s.types),
      ...rb.destructurePatternTypes, ...rb.bindingIdentifierTypes,
      ...rb.patternReadSpecs.flatMap((s) => s.types),
      ...rb.literalNodeTypes, ...rb.callSpecs.flatMap((s) => s.types), ...rb.commentTypes!,
      ...(nvp.fields ?? []).flatMap((f) => f.types), ...(nvp.operators ?? []).flatMap((o) => o.types),
      ...rb.valueShapes!.function!, ...(rb.detachedOperands?.types ?? []),
      ...(rb.scopeGates?.types ?? []), ...(rb.nameOnlyChildren ?? []).flatMap((c) => c.types),
      ...(rb.omittableChildren ?? []).flatMap((c) => c.types),
    ]);
    expect(named.size).toBeGreaterThan(30);
    const missing: string[] = [];
    for (const t of named) if (!(await pool.hasNodeType("ruby", t))) missing.push(t);
    expect(missing).toEqual([]);
    // the probe is not vacuous
    expect(await pool.hasNodeType("ruby", "method_call")).toBe(false);
  });

  it("the fields the executor names are present on live parses", async () => {
    const rb = getLanguageSupport("ruby")!;
    // `parameters` on all five unit types
    const root = await parseRb([
      "def f(a, b = 1) end",
      "def self.g(x) end",
      "h = ->(y) { y }",
      "xs.each { |i| i }",
      "xs.each do |k, v| k end",
    ].join("\n"));
    for (const t of rb.functionNodeTypes) {
      // (a lambda's own body `block` has no parameters; the `each { |i| }` one does)
      const units: TsNode[] = [];
      walk(root, (n) => { if (n.type === t) units.push(n); });
      expect(units.some((u) => selectPath(u, rb.paramsField) !== null), t).toBe(true);
    }
    // call: method / arguments / receiver, with and without parens
    for (const src of ['system("ls", d)\n', 'system "ls", d\n']) {
      const call = firstOf(await parseRb(src), "call");
      expect(selectPath(call, rb.callSpecs[0]!.calleeField)!.text).toBe("system");
      expect(selectPath(call, rb.callSpecs[0]!.argsField)!.namedChildren.map((c) => c.type)).toEqual(["string", "identifier"]);
    }
    expect(firstOf(await parseRb("a.b(c)\n"), "call").childForFieldName(rb.nonValuePositions!.receiverField!)!.text).toBe("a");
    // assignment specs
    const asg = firstOf(await parseRb("x = f\n"), "assignment");
    expect(selectChild(asg, rb.assignmentSpecs[0]!.lhs)!.text).toBe("x");
    expect(selectChild(asg, rb.assignmentSpecs[0]!.rhs)!.text).toBe("f");
    const op = firstOf(await parseRb("a ||= x\n"), "operator_assignment");
    expect(selectChild(op, rb.assignmentSpecs[0]!.lhs)!.text).toBe("a");
    expect(selectChild(op, rb.assignmentSpecs[0]!.rhs)!.text).toBe("x");
    const forNode = firstOf(await parseRb("for k in list\n  k\nend\n"), "for");
    expect(selectChild(forNode, rb.assignmentSpecs[1]!.lhs)!.text).toBe("k");
    expect(selectChild(forNode, rb.assignmentSpecs[1]!.rhs)!.text).toContain("list");
    // the conditional's condition, binary / unary operators
    const cond = firstOf(await parseRb("c ? p : q\n"), "conditional");
    expect(cond.childForFieldName("condition")!.text).toBe("c");
    expect(firstOf(await parseRb("a and b\n"), "binary").childForFieldName("operator")!.text).toBe("and");
    expect(firstOf(await parseRb("not d\n"), "unary").childForFieldName("operator")!.text).toBe("not");
    // optional / keyword parameter default values
    const opt = firstOf(await parseRb("def f(b = c, k: d) end\n"), "optional_parameter");
    expect(opt.childForFieldName("value")!.text).toBe("c");
    const kw = firstOf(await parseRb("def f(b = c, k: d) end\n"), "keyword_parameter");
    expect(kw.childForFieldName("value")!.text).toBe("d");
  });

  it("binds names the way Ruby does (params, multiple assignment, block params)", async () => {
    const m = firstOf(await parseRb("def f(a, b = c, *r, k:, o: 2, **h, &blk)\nend\n"), "method");
    expect(paramBindings(m, "ruby").map((b) => b.name)).toEqual(["a", "b", "r", "k", "o", "h", "blk"]);
    expect(unitNames(m, "ruby")).toEqual(["f"]);
    const sm = firstOf(await parseRb("def self.store(path) end\n"), "singleton_method");
    expect(unitNames(sm, "ruby")).toEqual(["store"]);
    expect(paramBindings(sm, "ruby").map((b) => b.name)).toEqual(["path"]);
    const blk = firstOf(await parseRb("xs.each do |a, (b, c)| end\n"), "do_block");
    expect(paramBindings(blk, "ruby").map((b) => b.name)).toEqual(["a", "b", "c"]);
    // `a.b, h[:k], (c, d), *r = v`: only c, d and r are bound; the call and element targets are reads
    const lhs = firstOf(await parseRb("a.b, h[:k], (c, d), *r = v\n"), "left_assignment_list");
    expect(bindingLeafNames(lhs, "ruby").sort()).toEqual(["c", "d", "r"]);
    const consts = firstOf(await parseRb("A, B = 1, 2\n"), "left_assignment_list");
    expect(bindingLeafNames(consts, "ruby")).toEqual(["A", "B"]);
  });

  it("detachedOperands resolves a heredoc beginning to its own body (E1)", async () => {
    const rb = getLanguageSupport("ruby")!;
    const d = rb.detachedOperands!;
    expect(d.types).toEqual(["heredoc_beginning"]);
    for (const t of d.types) expect(await pool.hasNodeType("ruby", t)).toBe(true);
    const all = (root: TsNode, type: string): TsNode[] => {
      const out: TsNode[] = [];
      walk(root, (n) => { if (n.type === type) out.push(n); });
      return out;
    };
    const bodyEnd = (n: TsNode): string | undefined => {
      const b = d.resolve(n);
      if (!b) return undefined;
      expect(b.type).toBe("heredoc_body");
      return b.namedChildren[b.namedChildCount - 1]!.text;
    };
    // assignment
    const asg = await parseRb("q = <<~SQL\n  select #{x}\nSQL\nputs q\n");
    expect(all(asg, "heredoc_beginning").map(bodyEnd)).toEqual(["SQL"]);
    // a call argument
    const arg = await parseRb("User.find_by_sql(<<~SQL)\n  select #{x}\nSQL\n");
    expect(all(arg, "heredoc_beginning").map(bodyEnd)).toEqual(["SQL"]);
    // two on one line (one nested deeper), bodies in order, a comment in between
    const two = await parseRb("f(<<~A, g(<<~B)) # note\n  a\nA\n  b\nB\n");
    expect(all(two, "heredoc_beginning").map(bodyEnd)).toEqual(["A", "B"]);
    // inside a method's `if` branch and inside an inline block (the body follows the outer statement)
    const nested = await parseRb("def f\n  if c\n    q = <<~A\n      x\n    A\n  end\n  xs.each { |i| t(<<~B) }\n  b\nB\nend\n");
    expect(all(nested, "heredoc_beginning").map(bodyEnd)).toEqual(["A", "B"]);
    // nothing detached: not a heredoc beginning
    expect(d.resolve(firstOf(asg, "identifier"))).toBeNull();
  });

  it("detachedOperands: statements sharing a line with `;` each get their own body (review F1)", async () => {
    const d = getLanguageSupport("ruby")!.detachedOperands!;
    const begins = (root: TsNode): TsNode[] => {
      const out: TsNode[] = [];
      walk(root, (n) => { if (n.type === "heredoc_beginning") out.push(n); });
      return out;
    };
    /** Each beginning's body, by its first content line (trimmed), or null. */
    const contents = (root: TsNode): (string | null)[] =>
      begins(root).map((b) => d.resolve(b)?.text.trim().split("\n")[0]!.trim() ?? null);
    expect(contents(await parseRb("a = f(<<~A); b = g(<<~B)\n  aa\nA\n  bb\nB\n"))).toEqual(["aa", "bb"]);
    // the same terminator twice
    expect(contents(await parseRb("a = f(<<~SQL); b = g(<<~SQL)\n  one\nSQL\n  two\nSQL\n"))).toEqual(["one", "two"]);
    expect(contents(await parseRb("def m\n  xs.each { |i| t(<<~A) }; u(<<~B)\n    aa\n  A\n    bb\n  B\nend\n"))).toEqual(["aa", "bb"]);
    expect(contents(await parseRb("f(<<~A); g(1)\n  aa\nA\n"))).toEqual(["aa"]);
  });

  it("detachedOperands: a missing body or terminator resolves to null, never a wrong body (review F1/F2)", async () => {
    const d = getLanguageSupport("ruby")!.detachedOperands!;
    const resolveFirst = async (src: string): Promise<TsNode | null> => {
      const tree = await pool.parse("ruby", src);
      let b: TsNode | null = null;
      walk(tree!.rootNode as unknown as TsNode, (n) => { if (!b && n.type === "heredoc_beginning") b = n; });
      expect(b, src).not.toBeNull();
      return d.resolve(b!);
    };
    expect(await resolveFirst("f(<<~A)\n")).toBeNull(); // no body text, no terminator
    expect(await resolveFirst("f(<<~A)\n  a\n")).toBeNull(); // no terminator
    // an empty body with its terminator is a real (empty) body
    expect((await resolveFirst("f(<<~A)\nA\n"))?.type).toBe("heredoc_body");
    // quoted and dashed openers name the same terminator
    expect((await resolveFirst("f(<<-'A')\n  a\n  A\n"))?.type).toBe("heredoc_body");
    expect((await resolveFirst('f(<<"A")\na\nA\n'))?.type).toBe("heredoc_body");
  });

  it("resolveImport resolves require_relative paths relative to the requiring file", () => {
    const rb = getLanguageSupport("ruby")!;
    const files = new Set(["app/lib/helper.rb", "app/x.rb", "lib/top.rb"]);
    expect(rb.resolveImport("lib/helper", "app/x.rb", files)).toBe("app/lib/helper.rb");
    expect(rb.resolveImport("./lib/helper.rb", "app/x.rb", files)).toBe("app/lib/helper.rb");
    expect(rb.resolveImport("../lib/top", "app/x.rb", files)).toBe("lib/top.rb");
    // a bare name is relative too, and null when absent
    expect(rb.resolveImport("open3", "app/x.rb", files)).toBeNull();
    expect(rb.resolveImport("open3", "app/x.rb", new Set(["app/open3.rb"]))).toBe("app/open3.rb");
    expect(rb.resolveImport("/etc/passwd", "app/x.rb", files)).toBeNull();
    expect(rb.resolveImport("../../../etc/x", "app/x.rb", files)).toBeNull();
    expect(rb.resolveImport("", "app/x.rb", files)).toBeNull();
    // `.rb` is probed first: an extensionless sibling does not shadow x.rb
    expect(rb.resolveImport("x", "app/y.rb", new Set(["app/x", "app/x.rb"]))).toBe("app/x.rb");
    expect(rb.resolveImport("x", "app/y.rb", new Set(["app/x"]))).toBe("app/x");
  });
});
