import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { ParserPool, RUNTIME_SHIMS, iswupper, iswxdigit, mappedGrammarFiles } from "@scanx-sec/parser";

const require = createRequire(import.meta.url);

/** Function names the web-tree-sitter runtime itself provides: its wasm exports and its JS library. */
function runtimeProvided(): Set<string> {
  const names = new Set<string>();
  const wasm = new WebAssembly.Module(readFileSync(require.resolve("web-tree-sitter/tree-sitter.wasm")));
  for (const e of WebAssembly.Module.exports(wasm)) names.add(e.name);
  const js = readFileSync(require.resolve("web-tree-sitter/tree-sitter.js"), "utf8");
  const lib = /asmLibraryArg=\{([^}]*)\}/.exec(js);
  if (!lib) throw new Error("web-tree-sitter layout changed: asmLibraryArg not found — update this guard");
  for (const entry of lib[1]!.split(",")) names.add(entry.split(":")[0]!.trim());
  return names;
}

describe("grammar runtime imports", () => {
  it("every function a mapped grammar imports is provided by the runtime or RUNTIME_SHIMS", () => {
    const provided = runtimeProvided();
    const missing: string[] = [];
    for (const file of mappedGrammarFiles()) {
      const mod = new WebAssembly.Module(readFileSync(require.resolve(`tree-sitter-wasms/out/${file}`)));
      for (const imp of WebAssembly.Module.imports(mod)) {
        if (imp.kind === "function" && !provided.has(imp.name) && !(imp.name in RUNTIME_SHIMS)) missing.push(`${file}: ${imp.name}`);
      }
    }
    // A name here would fault at its first call, silently leaving that file unparsed: add it to RUNTIME_SHIMS.
    expect(missing).toEqual([]);
  });
});

describe("libc shims", () => {
  it("iswupper follows Unicode case and rejects non-letters and invalid code points", () => {
    expect([..."AZÄΩ"].map((c) => iswupper(c.codePointAt(0)!))).toEqual([1, 1, 1, 1]);
    expect([..."az1_ ß"].map((c) => iswupper(c.codePointAt(0)!))).toEqual([0, 0, 0, 0, 0, 0]);
    expect(iswupper(-1)).toBe(0);
    expect(iswupper(0x110000)).toBe(0);
  });
  it("iswxdigit accepts ASCII hex digits only", () => {
    expect([..."09afAF"].map((c) => iswxdigit(c.codePointAt(0)!))).toEqual([1, 1, 1, 1, 1, 1]);
    expect([..."gG-x０"].map((c) => iswxdigit(c.codePointAt(0)!))).toEqual([0, 0, 0, 0, 0]);
  });
});

describe("grammars that need the shims", () => {
  it("parses ruby with constants, heredocs and interpolation", async () => {
    const pool = new ParserPool();
    const src = 'class Users < ApplicationController\n  def show\n    sql = <<~SQL\n      select #{params[:id]}\n    SQL\n    `ls #{params[:dir]}`\n    User.where("id = #{params[:id]}")\n  end\nend\n';
    const tree = await pool.parse("ruby", src);
    expect(tree).not.toBeNull();
    expect(tree!.rootNode.hasError()).toBe(false);
    expect(tree!.rootNode.toString()).toContain("(class name: (constant)");
    tree!.delete();
    pool.dispose();
  });
  it("parses php strings and heredocs with \\x and \\u escapes", async () => {
    const pool = new ParserPool();
    for (const src of [
      String.raw`<?php echo "\u{1F600} \x41 \101";`,
      "<?php $x = <<<EOT\nhi " + String.raw`\u{41} \x41 $name {$a['b']}` + "\nEOT;\n",
    ]) {
      const tree = await pool.parse("php", src);
      expect(tree, src).not.toBeNull();
      expect(tree!.rootNode.hasError(), src).toBe(false);
      tree!.delete();
    }
    pool.dispose();
  });
});
