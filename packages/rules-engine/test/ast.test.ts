import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import { walk, line, functionUnits, enclosingFunctionName, selectChild, selectPath, nestedScopeOf, getLanguageSupport, type TsNode } from "@scanx-sec/rules-engine";
import type { LanguageId } from "@scanx-sec/parser";

const pool = new ParserPool();

describe("ast helpers", () => {
  it("walk visits nested named nodes; line is 1-based", async () => {
    const tree = (await pool.parse("typescript", "const a = 1;\nfunction f() { return a; }\n"))!;
    const types: string[] = [];
    walk(tree.rootNode, (n) => types.push(n.type));
    expect(types).toContain("function_declaration");
    const fn = types.includes("function_declaration");
    expect(fn).toBe(true);
    let fnNode: any; walk(tree.rootNode, (n) => { if (n.type === "function_declaration") fnNode = n; });
    expect(line(fnNode)).toBe(2);
  });
  it("functionUnits finds functions plus the root, across languages", async () => {
    const ts = (await pool.parse("typescript", "function a(){}\nconst b = () => 1;\n"))!;
    const units = functionUnits(ts.rootNode, "typescript");
    expect(units.length).toBe(3); // a, arrow, root
    const py = (await pool.parse("python", "def f():\n    return 1\n"))!;
    expect(functionUnits(py.rootNode, "python").length).toBe(2);
  });
  it("enclosingFunctionName resolves names and defaults to (top-level)", async () => {
    const tree = (await pool.parse("typescript", "function outer() { const t = 1; }\nconst x = 2;\n"))!;
    let inner: any, top: any;
    walk(tree.rootNode, (n) => { if (n.text === "t") inner = n; if (n.text === "x" && !top) top = n; });
    expect(enclosingFunctionName(inner, "typescript")).toBe("outer");
    expect(enclosingFunctionName(top, "typescript")).toBe("(top-level)");
  });
  it("enclosingFunctionName resolves a TS class method name", async () => {
    const tree = (await pool.parse("typescript", "class C { doWork() { const t = 1; } }\n"))!;
    let inner: any;
    walk(tree.rootNode, (n) => { if (n.text === "t") inner = n; });
    expect(enclosingFunctionName(inner, "typescript")).toBe("doWork");
  });
  // selectChild is the generic resolver behind ChildSelector (languages/types.ts):
  // it must implement all three addressing forms and nothing else. Probed on a
  // TS tree, so the assertions are about the MECHANISM, not about any grammar an
  // executor that uses it happens to target.
  it("selectChild resolves a field name, a child type and a named-child index", async () => {
    const tree = (await pool.parse("typescript", "const a = f(1);\n"))!;
    let declarator: any;
    walk(tree.rootNode, (n) => { if (n.type === "variable_declarator") declarator = n; });
    expect(declarator).toBeDefined();
    // string => childForFieldName
    expect(selectChild(declarator, "name")!.text).toBe("a");
    expect(selectChild(declarator, "value")!.text).toBe("f(1)");
    // { childType } => first named child of that type
    expect(selectChild(declarator, { childType: "call_expression" })!.text).toBe("f(1)");
    // { namedIndex } => position among named children, negative from the end
    expect(selectChild(declarator, { namedIndex: 0 })!.text).toBe("a");
    expect(selectChild(declarator, { namedIndex: 1 })!.text).toBe("f(1)");
    expect(selectChild(declarator, { namedIndex: -1 })!.text).toBe("f(1)");
    expect(selectChild(declarator, { namedIndex: -2 })!.text).toBe("a");
  });
  it("selectChild returns null (never throws) for a child that is not there", async () => {
    const tree = (await pool.parse("typescript", "let a;\n"))!;
    let declarator: any;
    walk(tree.rootNode, (n) => { if (n.type === "variable_declarator") declarator = n; });
    // A declaration with no initializer: this null is what makes the taint walk
    // SKIP the node rather than clear an existing taint on the name.
    expect(selectChild(declarator, "value")).toBeNull();
    expect(selectChild(declarator, { childType: "call_expression" })).toBeNull();
    expect(selectChild(declarator, { namedIndex: 1 })).toBeNull();
    expect(selectChild(declarator, { namedIndex: -5 })).toBeNull();
  });
  // selectPath is selectChild folded over a PATH of selectors (SelectorPath in
  // languages/types.ts). Same discipline as selectChild: the mechanism is
  // generic, the node types below belong to the grammars being probed, not to
  // ast.ts.
  it("selectPath with a bare selector is exactly selectChild", async () => {
    const tree = (await pool.parse("typescript", "const a = f(1);\n"))!;
    let declarator: TsNode | null = null;
    walk(tree.rootNode, (n) => { if (n.type === "variable_declarator") declarator = n; });
    expect(declarator).not.toBeNull();
    // every one of ChildSelector's three forms passes straight through
    for (const sel of ["name", { childType: "call_expression" }, { namedIndex: -1 }] as const) {
      const viaChild = selectChild(declarator!, sel);
      const viaPath = selectPath(declarator!, sel);
      expect(viaPath).not.toBeNull();
      expect(viaPath!.startIndex).toBe(viaChild!.startIndex);
      expect(viaPath!.endIndex).toBe(viaChild!.endIndex);
    }
    // ...including the misses: a bare selector that resolves to nothing is null
    expect(selectPath(declarator!, "value-that-does-not-exist")).toBeNull();
  });

  it("selectPath descends an array of selectors stepwise (kotlin's two-level call suffix)", async () => {
    // THE SHAPE THAT MOTIVATED THE PATH: tree-sitter-kotlin puts a call's
    // argument list TWO levels below the call node
    // (call_expression > call_suffix > value_arguments), which no single
    // ChildSelector can reach.
    const tree = (await pool.parse("kotlin", "fun m() { db.rawQuery(q, null) }"))!;
    let call: TsNode | null = null;
    walk(tree.rootNode, (n) => { if (n.type === "call_expression" && !call) call = n; });
    expect(call).not.toBeNull();
    const args = selectPath(call!, [{ childType: "call_suffix" }, { childType: "value_arguments" }]);
    expect(args).not.toBeNull();
    expect(args!.type).toBe("value_arguments");
    expect(args!.namedChildren.map((c) => c.text)).toEqual(["q", "null"]);
    // a one-element array is the same as the bare selector it contains
    expect(selectPath(call!, [{ namedIndex: 0 }])!.text).toBe("db.rawQuery");
    tree.delete();
  });

  it("selectPath is null-propagating: a path that breaks at any step yields null", async () => {
    // A trailing-lambda call has call_suffix but NO value_arguments under it,
    // so the path breaks at its SECOND step...
    const lambda = (await pool.parse("kotlin", "fun m() { list.forEach { x -> g(x) } }"))!;
    let call: TsNode | null = null;
    walk(lambda.rootNode, (n) => { if (n.type === "call_expression" && !call) call = n; });
    expect(selectPath(call!, [{ childType: "call_suffix" }, { childType: "value_arguments" }])).toBeNull();
    // ...and a path whose FIRST step misses never looks at the rest.
    expect(selectPath(call!, [{ childType: "no_such_node" }, { namedIndex: 0 }])).toBeNull();
    // an out-of-range index mid-path is a miss like any other
    expect(selectPath(call!, [{ childType: "call_suffix" }, { namedIndex: 9 }])).toBeNull();
    lambda.delete();
  });

  it("selectPath of an EMPTY array is null, not the node itself", async () => {
    // Documented, deliberate: every caller reads the result as "the child the
    // executor named". An empty path names no child, and returning the node
    // itself would silently hand a caller the CALL where it asked for the
    // argument list (and, in taint.ts, trip the self-assignment guard's
    // lhs === rhs shape from the other direction). A miss is the honest answer.
    const tree = (await pool.parse("typescript", "const a = f(1);\n"))!;
    let declarator: TsNode | null = null;
    walk(tree.rootNode, (n) => { if (n.type === "variable_declarator") declarator = n; });
    expect(selectPath(declarator!, [])).toBeNull();
    tree.delete();
  });

  // E2 (ruby spec §6.2): AssignmentSpec.lhs / rhs became SelectorPaths and every
  // reader switched from selectChild to selectPath. For every executor whose
  // assignment selectors are BARE, the two must agree node for node on real
  // assignments of that grammar — that is the byte-for-byte equivalence claim.
  it("every executor's bare assignment selectors resolve identically through selectPath and selectChild", async () => {
    const samples: [LanguageId, string][] = [
      ["typescript", "let a = f(1); a = g(a); const { b, c } = req.query; for (const k of ks) { x += k; }\n"],
      ["python", "a = f(1)\nb, c = a\nfor k in ks:\n    x = k\n"],
      ["java", "class C { void m() { String a = f(1); a = g(a); int x = 0; x += 1; } }\n"],
      ["go", "package p\nfunc m() { a := f(1); var b = a; b = g(b); var c int; _ = c }\n"],
      ["php", "<?php $a = f(1); $b = $a; $b .= 'x'; list($c, $d) = $e;\n"],
      ["csharp", "class C { void M() { var a = F(1); a = G(a); int x; x += 1; } }\n"],
      ["kotlin", "fun m() { val a = f(1); var b: String; b = a; val (c, d) = p }\n"],
      ["ruby", "a = f(1)\nb += a\nc, d = a, 1\nfor k in ks do x = k end\n"],
    ];
    let compared = 0;
    for (const [lang, src] of samples) {
      const support = getLanguageSupport(lang)!;
      const tree = (await pool.parse(lang, src))!;
      walk(tree.rootNode, (n) => {
        for (const spec of support.assignmentSpecs) {
          if (!spec.types.includes(n.type)) continue;
          for (const sel of [spec.lhs, spec.rhs]) {
            if (Array.isArray(sel)) continue; // a path has no selectChild counterpart
            const a = selectChild(n, sel), b = selectPath(n, sel);
            expect(b?.id ?? null, `${lang} ${n.type} ${JSON.stringify(sel)}`).toBe(a?.id ?? null);
            compared++;
          }
        }
      });
      tree.delete();
    }
    // not vacuous: every sample produced assignments
    expect(compared).toBeGreaterThan(30);
  });

  it("nestedScopeOf names the innermost scope node between an assignment and its target, or null for a direct child", async () => {
    const support = getLanguageSupport("ruby")!;
    const scopes = new Set(support.functionNodeTypes);
    const tree = (await pool.parse("ruby", "items.each { |id| f(id) }\nx = 1\n"))!;
    const nodes: TsNode[] = [];
    walk(tree.rootNode, (n) => nodes.push(n));
    const call = nodes.find((n) => n.type === "call" && n.childForFieldName("block"))!;
    const params = selectPath(call, ["block", "parameters"])!;
    expect(nestedScopeOf(call, params, scopes)?.id).toBe(call.childForFieldName("block")!.id);
    const asg = nodes.find((n) => n.type === "assignment")!;
    expect(nestedScopeOf(asg, asg.childForFieldName("left")!, scopes)).toBeNull();
    tree.delete();
  });

  // Same ratchet as summary.test.ts / linker.test.ts / taint.test.ts. ast.ts
  // now hosts the generic node indexing the whole taint engine walks, so it is
  // exactly the file where a "just check for this node type" shortcut would be
  // tempting — and it was the only engine module without the guard.
  it("does not inline grammar node-type literals in ast.ts (per-language executor invariant)", () => {
    const astPath = fileURLToPath(new URL("../src/ast.ts", import.meta.url));
    const src = readFileSync(astPath, "utf8");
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
        expect(src, `ast.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
    // no quoted snake_case grammar node-type literal at all
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
    // no language names or file extensions (Plan 4: extended to the five
    // breadth languages — java/go/php/csharp/kotlin — so this guard actually
    // polices them too, not just the original three)
    for (const l of [
      "typescript", "javascript", "python", "tsx", ".ts", ".js", ".py",
      "java", "go", "php", "csharp", "kotlin", ".java", ".go", ".php", ".cs", ".kt",
    ])
      expect(src.toLowerCase()).not.toContain(`"${l}"`);
  });
});
