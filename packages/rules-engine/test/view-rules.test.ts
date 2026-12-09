import { describe, it, expect, afterAll } from "vitest";
import { ParserPool } from "@scanx-sec/parser";
import { RuleEngine, loadRuleFiles, parseRuleFile, viewSpanMatches, type ViewSpan } from "@scanx-sec/rules-engine";

const head = (id: string, langs = "[razor, aspx]") => `id: ${id}\nseverity: medium\nlanguages: ${langs}\nmessage: m\n`;
const errorsOf = (text: string) => parseRuleFile(text, "v.yaml").errors.filter((e) => e.level !== "warning");

describe("view: clause (loader)", () => {
  it("accepts a clause and a list of clauses", () => {
    const one = parseRuleFile(head("v.one") + "view:\n  kind: [raw]\n  context: [html]\n  text-not-matches: '^\"'\n", "v.yaml");
    expect(one.errors).toEqual([]);
    expect(one.pack!.rules[0]!.view).toEqual([{ kind: ["raw"], context: ["html"], "text-not-matches": '^"' }]);
    const two = parseRuleFile(head("v.two") + "view:\n  - { kind: [form], data: { method: post, hasToken: false } }\n  - { kind: [directive], directive: { name: 'page', attr: validaterequest, value: 'false' } }\n", "v.yaml");
    expect(two.errors).toEqual([]);
    expect(two.pack!.rules[0]!.view).toHaveLength(2);
  });
  it("rejects a bad kind, a bad context, a bad regex and an unknown key, naming the rule", () => {
    const bad = errorsOf(head("v.bad") + "view:\n  kind: [rawish]\n  context: [head]\n  text-matches: '('\n  colour: red\n");
    expect(bad.every((e) => e.ruleId === "v.bad")).toBe(true);
    const msgs = bad.map((e) => e.message).join("\n");
    expect(msgs).toMatch(/view\.kind/);
    expect(msgs).toMatch(/view\.context/);
    expect(msgs).toMatch(/view\.text-matches/);
    expect(msgs).toMatch(/colour/);
  });
  it("rejects a view: rule on a language without views, and one mixed with pattern", () => {
    expect(errorsOf(head("v.cs", "[csharp]") + "view:\n  kind: [raw]\n").map((e) => e.message).join()).toMatch(/view languages/);
    expect(errorsOf(head("v.mix") + "pattern: foo()\nview:\n  kind: [raw]\n").map((e) => e.message).join()).toMatch(/exactly one/);
    expect(errorsOf(head("v.dir") + "view:\n  kind: [directive]\n  directive: { name: '(' }\n").length).toBeGreaterThan(0);
  });
});

describe("viewSpanMatches", () => {
  const span = (over: Partial<ViewSpan>): ViewSpan => ({ kind: "encoded", text: "Model.Name", line: 1, column: 0, context: "html", ...over });
  it("filters by kind, context, text and data", () => {
    expect(viewSpanMatches({ kind: ["raw"] }, span({ kind: "raw" }))).toBe(true);
    expect(viewSpanMatches({ kind: ["raw"] }, span({}))).toBe(false);
    expect(viewSpanMatches({ context: ["script"] }, span({ context: "script" }))).toBe(true);
    expect(viewSpanMatches({ "text-not-matches": "^\"" }, span({ text: "\"x\"" }))).toBe(false);
    expect(viewSpanMatches({ "text-matches": "Json" }, span({ text: "Json.Encode(Model)" }))).toBe(true);
    expect(viewSpanMatches({ data: { method: "post", hasToken: false } }, span({ kind: "form", data: { method: "post", hasToken: false } }))).toBe(true);
    expect(viewSpanMatches({ data: { method: "post" } }, span({ kind: "form", data: { method: "get" } }))).toBe(false);
    expect(viewSpanMatches({ data: { method: "post" } }, span({ kind: "form" }))).toBe(false);
  });
  it("matches directive attributes case-insensitively", () => {
    const d = span({ kind: "directive", data: { name: "page", attrs: { validaterequest: "False" } } });
    expect(viewSpanMatches({ directive: { name: "^(page|control)$", attr: "ValidateRequest", value: "^false$" } }, d)).toBe(true);
    expect(viewSpanMatches({ directive: { name: "^master$", attr: "validaterequest" } }, d)).toBe(false);
    expect(viewSpanMatches({ directive: { attr: "enableviewstatemac" } }, d)).toBe(false);
  });
});

describe("view rules in the engine", () => {
  const pool = new ParserPool();
  const engine = new RuleEngine(pool);
  afterAll(() => { engine.dispose(); pool.dispose(); });
  const { rules, extraSources } = loadRuleFiles([{
    file: "v.yaml",
    text: "rules:\n" + [
      "  - id: v.raw\n    severity: high\n    languages: [razor, aspx]\n    message: raw\n    view:\n      kind: [raw]\n      text-not-matches: '^\\s*Html\\.Raw\\(\\s*\"[^\"]*\"\\s*\\)$'\n",
      "  - id: v.form\n    severity: medium\n    languages: [razor]\n    message: form\n    group: { by: file, title: forms }\n    view:\n      kind: [form]\n      data: { method: post, hasToken: false }\n",
    ].join(""),
  }]);
  it("reports view spans at their view line, fingerprinted per occurrence", async () => {
    const view = "<p>@Html.Raw(Model.A)</p>\n<p>@Html.Raw(\"<b>ok</b>\")</p>\n<p>@Html.Raw(Model.A)</p>\n<form method=\"post\">\n</form>\n";
    const { findings } = await engine.analyzeFile(rules, extraSources, "Views/A.cshtml", "razor", view, () => {});
    expect(findings.map((f) => [f.ruleId, f.startLine])).toEqual([["v.raw", 1], ["v.raw", 3], ["v.form", 4]]);
    expect(findings[0]!.fingerprint).not.toBe(findings[1]!.fingerprint);
    expect(findings[2]!.group).toBeDefined();
    expect(findings[0]!.file).toBe("Views/A.cshtml");
  });
  it("runs view rules only on their own view languages", async () => {
    const { findings } = await engine.analyzeFile(rules, extraSources, "A.aspx", "aspx", "<form method=\"post\"></form>\n<%= Model.A %>\n", () => {});
    expect(findings.map((f) => f.ruleId)).toEqual(["v.raw"]);
  });
  it("still runs view rules on a view whose code could not be balanced", async () => {
    const warnings: string[] = [];
    const { findings } = await engine.analyzeFile(rules, extraSources, "Views/B.cshtml", "razor", "<p>@Html.Raw(Model.A)</p>\n@{\n", (m) => warnings.push(m));
    expect(findings.map((f) => f.ruleId)).toEqual(["v.raw"]);
    expect(warnings).toHaveLength(1);
  });
});
