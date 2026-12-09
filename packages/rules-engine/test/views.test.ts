import { describe, it, expect, afterAll } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import { RuleEngine, loadRuleFiles, ruleMayApply, getLanguageSupport, parseRuleFile } from "@scanx-sec/rules-engine";

const base = readFileSync(fileURLToPath(new URL("../../rules/csharp/base.yaml", import.meta.url)), "utf8");
const viewSources = [
  "extends-sources:",
  "  languages: [razor, aspx]",
  "  sources:",
  "    - { pattern: \"Model\" }",
  "    - { pattern: \"Model.$X\" }",
  "rules: []",
].join("\n");
const routeRule = (views: boolean) => [
  `id: t.route-${views}`,
  "severity: low",
  "languages: [csharp]",
  "message: m",
  "route:",
  "  methods: [POST]",
  ...(views ? [] : ["views: false"]),
].join("\n");

const { rules, extraSources, errors } = loadRuleFiles([
  { file: "base.yaml", text: base },
  { file: "views.yaml", text: viewSources },
  { file: "r1.yaml", text: routeRule(true) },
  { file: "r2.yaml", text: routeRule(false) },
  { file: "js.yaml", text: [
    "rules:",
    "  - { id: t.js-eval, severity: high, languages: [javascript], message: m, pattern: \"eval($X)\" }",
    "  - { id: t.js-eval-off, severity: high, languages: [javascript], message: m, pattern: \"eval($X)\", views: false }",
  ].join("\n") },
]);
const pool = new ParserPool();
const engine = new RuleEngine(pool);
afterAll(() => { engine.dispose(); pool.dispose(); });

const scan = async (file: string, src: string, warn: (m: string) => void = () => {}) => {
  const lang = file.endsWith(".cshtml") ? "razor" as const : "aspx" as const;
  return (await engine.analyzeFile(rules, extraSources, file, lang, src, warn)).findings;
};

describe("view files in the rules engine", () => {
  it("loads the fixture rules", () => {
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    expect(parseRuleFile("id: a.b\nseverity: low\nlanguages: [csharp]\nmessage: m\npattern: foo()\nviews: 3\n", "x.yaml").errors[0]!.message).toMatch(/views/);
  });

  it("registers razor and aspx as view executors hosted by C#", () => {
    expect(getLanguageSupport("razor")?.view?.host).toBe("csharp");
    expect(getLanguageSupport("aspx")?.view?.host).toBe("csharp");
  });

  it("runs an existing C# taint rule on view code, reporting the view line", async () => {
    const view = [
      "@model Shop.Item",
      "<h1>Items</h1>",
      "@{",
      "    var q = \"SELECT * FROM t WHERE id=\" + Request.QueryString[\"id\"];",
      "    var cmd = new SqlCommand(q, conn);",
      "}",
      "",
    ].join("\n");
    const f = await scan("Views/Home/Index.cshtml", view);
    const sql = f.filter((x) => x.ruleId === "cs.sql-injection");
    expect(sql.map((x) => [x.file, x.startLine])).toEqual([["Views/Home/Index.cshtml", 5]]);
  });

  it("uses the view's extends-sources: Html.Raw(Model.Bio) is cs.xss", async () => {
    const f = await scan("Views/Home/Bio.cshtml", "@model Person\n<div>\n  @Html.Raw(Model.Bio)\n</div>\n");
    expect(f.filter((x) => x.ruleId === "cs.xss").map((x) => x.startLine)).toEqual([3]);
  });

  it("runs C# rules on Web Forms nuggets: <%= Request[...] %> is cs.xss", async () => {
    const f = await scan("Default.aspx", "<%@ Page Language=\"C#\" %>\n<p><%= Request.QueryString[\"q\"] %></p>\n");
    expect(f.filter((x) => x.ruleId === "cs.xss").map((x) => x.startLine)).toEqual([2]);
  });

  it("does not report MVC helpers in <%= %> as cs.xss: they encode their own output (final review I2)", async () => {
    const f = await scan("Edit.aspx", "<%@ Page Language=\"C#\" %>\n<p><%= Html.TextBox(\"Name\", Model.Name) %></p>\n<p><%= Html.ActionLink(Model.Title, \"Index\") %></p>\n<p><%= Html.Raw(Model.Bio) %></p>\n");
    expect(f.filter((x) => x.ruleId === "cs.xss").map((x) => x.startLine)).toEqual([4]);
  });

  it("does not run rules marked views: false on views", async () => {
    const view = [
      "@functions {",
      "    public class HomeController : Controller {",
      "        [HttpPost]",
      "        public ActionResult Save(string a) { return View(); }",
      "    }",
      "}",
      "",
    ].join("\n");
    const f = await scan("Views/Home/Save.cshtml", view);
    expect(f.some((x) => x.ruleId === "t.route-true")).toBe(true);
    expect(f.some((x) => x.ruleId === "t.route-false")).toBe(false);
    const viewsOff = rules.find((r) => r.id === "t.route-false")!;
    expect(ruleMayApply(viewsOff, "Views/Home/Save.cshtml", "razor")).toBe(false);
    expect(ruleMayApply(rules.find((r) => r.id === "cs.xss")!, "Views/Home/Save.cshtml", "razor")).toBe(true);
    // Every C# pack route rule opts out of views.
    const packRoutes = rules.filter((r) => r.id.startsWith("cs.") && r.route);
    expect(packRoutes.length).toBeGreaterThan(0);
    expect(packRoutes.filter((r) => r.views !== false).map((r) => r.id)).toEqual([]);
  });

  it("a findings-only pass (views) collects no cross-file facts and keeps its findings", async () => {
    const cs = "class C { void M() { var q = Request.QueryString[\"q\"]; Helper(q); var cmd = new SqlCommand(q); } }\n";
    const full = await engine.analyzeFile(rules, extraSources, "C.cs", "csharp", cs, () => {});
    expect(full.facts.seeds.length).toBeGreaterThan(0);
    const lean = await engine.analyzeFile(rules, extraSources, "C.cs", "csharp", cs, () => {}, { facts: false });
    expect(lean.facts.seeds).toEqual([]);
    expect(lean.facts.summaries).toEqual([]);
    expect(lean.findings.map((f) => f.ruleId).sort()).toEqual(full.findings.map((f) => f.ruleId).sort());
  });

  it("runs JavaScript rules on inline scripts at the view line, not rules marked views: false (views depth)", async () => {
    const view = ["<p>@Model.A</p>", "<script>", "  var s = '@Model.B';", "  eval(s);", "</script>", ""].join("\n");
    const f = await scan("Views/Home/Js.cshtml", view);
    expect(f.filter((x) => x.ruleId.startsWith("t.js")).map((x) => [x.ruleId, x.file, x.startLine])).toEqual([["t.js-eval", "Views/Home/Js.cshtml", 4]]);
    const page = await scan("Js.aspx", ["<script>", " eval('<%= Request[\"q\"] %>');", "</script>", ""].join("\n"));
    expect(page.filter((x) => x.ruleId === "t.js-eval").map((x) => x.startLine)).toEqual([2]);
  });

  it("warns about an unbalanced view, skips its C# pass, and keeps scanning", async () => {
    const warnings: string[] = [];
    const f = await scan("Views/Home/Broken.cshtml", "@{\n  var cmd = new SqlCommand(Request.QueryString[\"q\"]);\n", (m) => warnings.push(m));
    expect(f).toEqual([]);
    expect(warnings).toEqual([expect.stringMatching(/^razor: could not parse Views\/Home\/Broken\.cshtml \(unclosed '\{' at line 1\)$/)]);
    const ok = await scan("Views/Home/Ok.cshtml", "@{\n  var cmd = new SqlCommand(Request.QueryString[\"q\"]);\n}\n");
    expect(ok.map((x) => x.ruleId)).toContain("cs.sql-injection");
  });
});
