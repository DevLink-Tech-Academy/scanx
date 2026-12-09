import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "@scanx-sec/core";
import { ParserPool, type LanguageId } from "@scanx-sec/parser";
import type { Rule } from "@scanx-sec/rules-engine";
import { SastAnalyzer } from "@scanx-sec/sast";

const cmdInjection: Rule = {
  id: "js.cmd-injection", severity: "critical", languages: ["typescript", "javascript"],
  message: "user input reaches exec", cwe: "CWE-78",
  taint: {
    sources: [{ pattern: "req.query.$X" }],
    sinks: [{ pattern: "exec($DATA)" }],
  },
};

const EVAL_RULE: Rule = {
  id: "ts-no-eval", severity: "high", languages: ["typescript", "javascript"],
  message: "eval() executes arbitrary code", cwe: "CWE-95", pattern: "eval($X)",
};

// Same constants as rules-engine's linker.test.ts / summary.test.ts — duplicated
// here verbatim (Task 8 brief) so this file stays independently runnable.
const WHERE_RULE: Rule = {
  id: "t.where", severity: "critical", languages: ["typescript", "javascript"], message: "m",
  taint: { sources: [{ pattern: "req.query.$X" }], sinks: [{ pattern: "({ $where: $DATA })" }] },
};
const DAO_SRC = [
  "function AllocationsDAO(db) {",
  "  this.getByUserIdAndThreshold = function (userId, threshold, cb) {",
  "    const q = { $where: `this.userId == ${userId}` };",
  "    return db.find(q, cb);",
  "  };",
  "}",
  "module.exports = { AllocationsDAO };",
].join("\n");
const ROUTE_SRC = [
  'const { AllocationsDAO } = require("../data/allocations-dao");',
  "function handler(req, res) {",
  "  const dao = new AllocationsDAO(db);",
  "  dao.getByUserIdAndThreshold(req.query.userId, 10, cb);",
  "}",
].join("\n");

/**
 * Every shipped language now has a grammar, so the "no grammar by design" path is
 * exercised by making the pool report one language `unmapped`. Returns the undo.
 */
function treatAsUnmapped(lang: LanguageId): () => void {
  const original = ParserPool.prototype.grammarStatus;
  ParserPool.prototype.grammarStatus = async function (this: ParserPool, l: LanguageId) {
    return l === lang ? { status: "unmapped" as const } : original.call(this, l);
  };
  return () => { ParserPool.prototype.grammarStatus = original; };
}

function setup(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-sast-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(join(abs, ".."), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
  return root;
}

async function run(
  root: string,
  files: string[],
  rules: Rule[] = [cmdInjection],
  opts: { linkBudgetMs?: number; reportMetric?: (name: string, value: number) => void; degrade?: (message: string) => void } = {},
) {
  const warnings: string[] = [];
  const skips: { file: string; reason: string }[] = [];
  const findings = await new SastAnalyzer({
    rules, extraSources: new Map(),
    ...(opts.linkBudgetMs !== undefined ? { linkBudgetMs: opts.linkBudgetMs } : {}),
  }).run(
    { rootDir: root, files },
    {
      config: loadConfig(root),
      warn: (m) => warnings.push(m),
      reportSkip: (file, reason) => skips.push({ file, reason }),
      ...(opts.reportMetric ? { reportMetric: opts.reportMetric } : {}),
      ...(opts.degrade ? { degrade: opts.degrade } : {}),
    },
  );
  return { findings, warnings, skips };
}

const VULNERABLE = [
  "function handler(req, res) {",
  "  const userCmd = req.query.cmd;",
  "  const full = `ls ${userCmd}`;",
  "  exec(full);",
  "}",
  "",
].join("\n");

describe("SastAnalyzer", () => {
  it("reports the taint flow in a vulnerable file with a trace", async () => {
    const root = setup({
      "src/app.ts": VULNERABLE,
      "src/clean.ts": "export const x = 1;\n",
    });
    const { findings, skips } = await run(root, ["src/app.ts", "src/clean.ts"]);
    expect(findings).toHaveLength(1);
    expect(findings[0].ruleId).toBe("js.cmd-injection");
    expect(findings[0].analyzer).toBe("sast");
    expect(findings[0].file).toBe("src/app.ts");
    expect(findings[0].startLine).toBe(4);
    expect(findings[0].trace!.length).toBeGreaterThanOrEqual(3);
    expect(findings[0].trace![0].note).toBe("source");
    expect(skips).toEqual([]);
  });

  it("produces no findings for a clean file", async () => {
    const root = setup({ "src/clean.ts": "export const x = 1;\nexec('ls');\n" });
    const { findings } = await run(root, ["src/clean.ts"]);
    expect(findings).toHaveLength(0);
  });

  it("skips files of unsupported extensions silently — non-code files are normal", async () => {
    const root = setup({
      "README.md": "# hi\nreq.query.cmd exec(x)\n",
      "data.json": '{"a":1}\n',
      "src/app.ts": VULNERABLE,
    });
    const { findings, skips, warnings } = await run(root, ["README.md", "data.json", "src/app.ts"]);
    expect(findings).toHaveLength(1);
    expect(skips).toEqual([]); // nothing counted: not a skip, not an error
    expect(warnings).toEqual([]);
  });

  it("reports unreadable files without throwing", async () => {
    const root = setup({});
    const { findings, skips, warnings } = await run(root, ["missing.ts"]);
    expect(findings).toHaveLength(0);
    expect(skips).toEqual([{ file: "missing.ts", reason: "unreadable" }]);
    expect(warnings.some((w) => w.includes("missing.ts"))).toBe(true);
  });

  it("a file in a language no rule speaks is neither read nor size-warned (Plan 13: big .xml data files)", async () => {
    const root = setup({ "data/big.xml": `<rows>${"<r/>".repeat(700 * 1024)}</rows>\n` });
    const { findings, skips, warnings } = await run(root, ["data/big.xml"]);
    expect(findings).toHaveLength(0);
    expect(skips).toEqual([]);
    expect(warnings).toEqual([]);
  });

  it("a file no rule's file-matches admits is neither read nor size-warned; a matching one still is", async () => {
    const webConfig = {
      id: "t.cfg", severity: "medium", languages: ["xml"], message: "m", "file-matches": "(^|/)web\\.config$",
      keypath: { path: "configuration.x", equals: "1" },
    } as unknown as Rule;
    const big = `<configuration>${"<r/>".repeat(700 * 1024)}</configuration>\n`;
    const root = setup({ "data/big.xml": big, "web.config": big });
    const { skips } = await run(root, ["data/big.xml", "web.config"], [webConfig]);
    expect(skips).toEqual([{ file: "web.config", reason: "too-large" }]);
  });

  it("reports oversize files as too-large instead of parsing them", async () => {
    // MAX_FILE_BYTES is 2 MiB; 3 MiB of syntactically valid TS is comfortably over.
    const root = setup({ "big.ts": `const s = "${"a".repeat(3 * 1024 * 1024)}";\n` });
    const { findings, skips, warnings } = await run(root, ["big.ts"]);
    expect(findings).toHaveLength(0);
    expect(skips).toEqual([{ file: "big.ts", reason: "too-large" }]);
    expect(warnings.some((w) => w.includes("big.ts"))).toBe(true);
  });

  it("does not throw on broken syntax (tree-sitter always returns a tree)", async () => {
    const root = setup({ "broken.ts": "function h(req { const c = req.query.cmd; exec(\n" });
    const { findings, skips } = await run(root, ["broken.ts"]);
    expect(Array.isArray(findings)).toBe(true);
    expect(skips).toEqual([]);
  });

  it("returns findings in file order across a mixed batch", async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 12; i++) files[`src/f${i}.ts`] = i % 2 === 0 ? VULNERABLE : "export const x = 1;\n";
    const root = setup(files);
    const rel = Object.keys(files);
    const { findings } = await run(root, rel);
    expect(findings).toHaveLength(6);
    expect(findings.map((f) => f.file)).toEqual(rel.filter((_, i) => i % 2 === 0));
  });

  it("does no work at all with an empty rule set (the CLI's Task 8 placeholder wiring)", async () => {
    // With no rules there is nothing any parse could find, so the analyzer must not
    // read or parse the repo — and must not report I/O problems it never hit.
    const root = setup({ "src/app.ts": VULNERABLE });
    const { findings, warnings, skips } = await run(root, ["src/app.ts", "missing.ts"], []);
    expect(findings).toHaveLength(0);
    expect(warnings).toEqual([]);
    expect(skips).toEqual([]);
  });

  it("warns once per scan per language whose grammar is unavailable", async () => {
    const root = setup({
      "a.rb": "def a\n 1\nend\n",
      "b.rb": "def b\n 2\nend\n",
      "ok.ts": "export const x = 1;\n",
    });
    const restore = treatAsUnmapped("ruby");
    try {
      const { warnings } = await run(root, ["a.rb", "b.rb", "ok.ts"], [EVAL_RULE]);
      const hits = warnings.filter((w) => /ruby grammar unavailable/.test(w));
      expect(hits).toHaveLength(1);
      expect(hits[0]).toMatch(/2 file\(s\)/);
    } finally {
      restore();
    }
  });

  it("a mapped grammar that fails to load degrades the analyzer (naming language and error); an unmapped one only warns", async () => {
    await new ParserPool().grammarAvailable("typescript"); // Parser.Language exists after init
    const Language = (await import("web-tree-sitter")).default.Language;
    const load = Language.load;
    const restore = treatAsUnmapped("ruby");
    Language.load = async (...args: Parameters<typeof load>) => {
      if (String(args[0]).includes("tree-sitter-java.wasm")) throw new Error("bad export type");
      return load.apply(Language, args);
    };
    try {
      const root = setup({ "A.java": "class A {}\n", "a.rb": "def a\n 1\nend\n", "ok.ts": "eval(x);\n" });
      const degraded: string[] = [];
      const { findings, warnings } = await run(root, ["A.java", "a.rb", "ok.ts"], [EVAL_RULE], { degrade: (m) => degraded.push(m) });
      expect(findings.map((f) => f.file)).toEqual(["ok.ts"]);
      expect(degraded).toHaveLength(1);
      expect(degraded[0]).toMatch(/java grammar failed to load \(bad export type\) — 1 file\(s\) not analyzed/);
      expect(warnings.filter((w) => /ruby grammar unavailable/.test(w))).toHaveLength(1);
      expect(warnings.some((w) => /java/.test(w))).toBe(false);

      // Without the java stub, an unmapped language alone is not a degradation.
      Language.load = load;
      const plain: string[] = [];
      await run(root, ["a.rb", "ok.ts"], [EVAL_RULE], { degrade: (m) => plain.push(m) });
      expect(plain).toEqual([]);
    } finally {
      Language.load = load;
      restore();
    }
  });

  it("end-to-end two-pass: cross-file taint finding with spliced trace", async () => {
    const root = setup({ "routes/allocations.js": ROUTE_SRC, "data/allocations-dao.js": DAO_SRC });
    const metrics: Record<string, number> = {};
    const { findings } = await run(
      root, ["routes/allocations.js", "data/allocations-dao.js"], [WHERE_RULE],
      { reportMetric: (k, v) => (metrics[k] = v) },
    );
    expect(findings.map((f) => f.ruleId)).toEqual(["t.where"]);
    expect(findings[0].file).toBe("data/allocations-dao.js");
    expect(new Set(findings[0].trace!.map((t) => t.file)).size).toBe(2);
    expect(metrics.sastLinkMs).toBeGreaterThanOrEqual(0);
  });

  it("warns when linking exceeds the budget and never throws on linker failure", async () => {
    const root = setup({ "a.js": "function h(req){ relay(req.query.x); }" });
    const { warnings } = await run(root, ["a.js"], [WHERE_RULE], { linkBudgetMs: 0, reportMetric: () => {} });
    expect(warnings.some((w) => /linking took \d+ms \(budget 0ms\)/.test(w))).toBe(true);
  });

  it("links a view to its _ViewStart layout before judging its forms (views depth)", async () => {
    const { rules } = await import("@scanx-sec/rules-engine").then((m) => m.loadRuleFiles([{
      file: "views.yaml",
      text: readFileSync(fileURLToPath(new URL("../../rules/csharp/views.yaml", import.meta.url)), "utf8"),
    }]));
    const form = "@using (Html.BeginForm(\"Save\", \"Home\", FormMethod.Post)) {\n  <input name=\"a\" />\n}\n";
    const files = {
      "Web/Views/_ViewStart.cshtml": "@{ Layout = \"~/Views/Shared/_Layout.cshtml\"; }\n",
      "Web/Views/Shared/_Layout.cshtml": "<body>@Html.AntiForgeryToken() @RenderBody()</body>\n",
      "Web/Views/Home/Edit.cshtml": form,
      "Other/Views/Home/Edit.cshtml": form,
      "Web/src/a.ts": VULNERABLE,
    };
    const root = setup(files);
    const { findings } = await run(root, Object.keys(files), [...rules, cmdInjection]);
    expect(findings.map((f) => [f.ruleId, f.file])).toEqual([
      ["cs.view-form-no-antiforgery", "Other/Views/Home/Edit.cshtml"],
      ["js.cmd-injection", "Web/src/a.ts"],
    ]);
  });

  it("links controllers to their views: a clean model is no view source, a tainted or unlinked one is (views depth)", async () => {
    const pack = (f: string) => readFileSync(fileURLToPath(new URL(`../../rules/csharp/${f}`, import.meta.url)), "utf8");
    const loaded = await import("@scanx-sec/rules-engine").then((m) => m.loadRuleFiles([{ file: "base.yaml", text: pack("base.yaml") }, { file: "views.yaml", text: pack("views.yaml") }]));
    const view = "@model Vm\n<div>@Html.Raw(Model.Bio)</div>\n<p>@Html.Raw(ViewBag.Note)</p>\n";
    const files = {
      "Web/Controllers/HomeController.cs": [
        "public class HomeController : Controller {",
        "  public ActionResult Clean() { return View(db.Load()); }",
        "  public ActionResult Dirty(string bio) { return View(new Vm { Bio = bio }); }",
        "}",
        "",
      ].join("\n"),
      "Web/Views/Home/Clean.cshtml": view,
      "Web/Views/Home/Dirty.cshtml": view,
      "Web/Views/Home/Orphan.cshtml": view,
    };
    const root = setup(files);
    const xss = async (opts: { views?: { modelSourceWhenUnlinked: boolean } }) => {
      const findings = await new SastAnalyzer({ ...loaded, ...opts }).run(
        { rootDir: root, files: Object.keys(files) },
        { config: loadConfig(root), warn: () => {}, reportSkip: () => {} },
      );
      return findings.filter((f) => f.ruleId === "cs.xss").map((f) => `${f.file}:${f.startLine}`);
    };
    expect(await xss({})).toEqual([
      "Web/Views/Home/Clean.cshtml:3",
      "Web/Views/Home/Dirty.cshtml:2", "Web/Views/Home/Dirty.cshtml:3",
      "Web/Views/Home/Orphan.cshtml:2", "Web/Views/Home/Orphan.cshtml:3",
    ]);
    expect(await xss({ views: { modelSourceWhenUnlinked: false } })).toEqual([
      "Web/Views/Home/Clean.cshtml:3",
      "Web/Views/Home/Dirty.cshtml:2", "Web/Views/Home/Dirty.cshtml:3",
      "Web/Views/Home/Orphan.cshtml:3",
    ]);
  });

  it("review I4: a view the pre-processor or the linking step throws on degrades to a warning, not a failed run", async () => {
    const { RuleEngine, loadRuleFiles } = await import("@scanx-sec/rules-engine");
    const { rules } = loadRuleFiles([{
      file: "views.yaml",
      text: readFileSync(fileURLToPath(new URL("../../rules/csharp/views.yaml", import.meta.url)), "utf8"),
    }]);
    const files = {
      "Views/Home/Bad.cshtml": "<p>x</p>\n",
      "Views/Home/Ok.cshtml": "<div>@Html.Raw(Model.Bio)</div>\n",
    };
    const root = setup(files);
    const orig = RuleEngine.prototype.prepareView;
    RuleEngine.prototype.prepareView = function (this: InstanceType<typeof RuleEngine>, lang, source) {
      if (source.includes("<p>x</p>")) throw new Error("boom");
      return orig.call(this, lang, source);
    };
    try {
      const { findings, warnings } = await run(root, Object.keys(files), rules);
      expect(findings.map((f) => [f.ruleId, f.file])).toEqual([["cs.view-raw-output", "Views/Home/Ok.cshtml"]]);
      expect(warnings.some((w) => /Views\/Home\/Bad\.cshtml.*boom/.test(w))).toBe(true);
    } finally {
      RuleEngine.prototype.prepareView = orig;
    }
  });

  it("does not inline grammar node-type literals or language names (executor invariant)", () => {
    const src = readFileSync(fileURLToPath(new URL("../src/analyzer.ts", import.meta.url)), "utf8");
    // No quoted snake_case grammar node type, in any of the three JS quotings.
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
    // No language-specific knowledge: detectLanguage owns extensions, executors own syntax.
    for (const t of ["typescript", "javascript", "python", "tsx", "java", ".ts", ".py"]) {
      for (const q of ['"', "'", "`"]) {
        expect(src, `analyzer.ts must not hardcode ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
  });
});
