import { describe, it, expect } from "vitest";
import { ParserPool } from "@scanx-sec/parser";
import { RuleEngine, applyProjectConditions, parseRuleFile, type Rule } from "@scanx-sec/rules-engine";

const pool = new ParserPool();
const CTRL = "app.post('/transfer', (req, res) => { res.send(1); });\n";
const rule = (extra: Partial<Rule>): Rule => ({
  id: "t.csrf", severity: "medium", languages: ["javascript"], message: "m",
  route: { methods: ["POST"] }, ...extra,
}) as Rule;

async function scan(r: Rule, files: Record<string, string>) {
  const engine = new RuleEngine(pool);
  const results = await Promise.all(Object.entries(files).map(([f, src]) => engine.analyzeFile([r], new Map(), f, "javascript", src, () => {})));
  return applyProjectConditions(results.flatMap((x) => x.findings), results.map((x) => x.facts), [r]);
}

describe("if-project-contains (Plan 12 Task 2)", () => {
  const r = rule({ "if-project-contains": ["$APP.use(session($O))"] } as Partial<Rule>);
  it("keeps the rule's findings when some file satisfies the precondition", async () => {
    expect(await scan(r, { "routes.js": CTRL, "app.js": "app.use(session({ secret: s }));\n" })).toHaveLength(1);
  });
  it("precondition absent: the rule reports nothing (a partial scan without the file included)", async () => {
    expect(await scan(r, { "routes.js": CTRL })).toEqual([]);
  });
  it("the rule's constraints restrict the precondition's captures", async () => {
    const c = rule({ "if-project-contains": ["$APP.use($MW($O))"], constraints: [{ metavar: "MW", matches: "^session$" }] } as Partial<Rule>);
    expect(await scan(c, { "routes.js": CTRL, "app.js": "app.use(helmet({}));\n" })).toEqual([]);
    expect(await scan(c, { "routes.js": CTRL, "app.js": "app.use(session({}));\n" })).toHaveLength(1);
  });
  it("unless- and if-project-contains both apply", async () => {
    const both = rule({ "if-project-contains": ["$APP.use(session($O))"], "unless-project-contains": ["$APP.use(csrf($O))"] } as Partial<Rule>);
    expect(await scan(both, { "routes.js": CTRL, "app.js": "app.use(session({}));\napp.use(csrf({}));\n" })).toEqual([]);
  });
  it("the loader validates it like unless-project-contains", () => {
    const base = "id: t.x\nseverity: low\nlanguages: [javascript]\nmessage: m\npattern: foo()\n";
    expect(parseRuleFile(base + "if-project-contains: [\"bar()\"]\n", "a.yaml").errors).toEqual([]);
    expect(parseRuleFile(base + "if-project-contains: 3\n", "a.yaml").errors.length).toBeGreaterThan(0);
  });
});

describe("if-project-contains on a pattern-either entry (FP tuning C1)", () => {
  const r: Rule = {
    id: "t.either", severity: "high", languages: ["javascript"], message: "m",
    "pattern-either": [
      { pattern: "disable($X)", "file-not-contains": ["stateless()"] },
      { pattern: "disable($X)", "file-contains": ["stateless()"], "if-project-contains": ["setCookie($N, $V)"] },
    ],
    constraints: [{ metavar: "N", matches: "token" }],
  } as Rule;
  it("an entry with a project precondition reports only when some file satisfies it", async () => {
    expect(await scan(r, { "cfg.js": "disable(csrf);\n" })).toHaveLength(1); // first entry
    expect(await scan(r, { "cfg.js": "stateless();\ndisable(csrf);\n" })).toEqual([]);
    expect(await scan(r, { "cfg.js": "stateless();\ndisable(csrf);\n", "auth.js": "setCookie('token', t);\n" })).toHaveLength(1);
  });
  it("the rule's constraints restrict the entry precondition's captures", async () => {
    expect(await scan(r, { "cfg.js": "stateless();\ndisable(csrf);\n", "auth.js": "setCookie('theme', t);\n" })).toEqual([]);
  });
  it("a gated entry's dropped finding does not take an ungated same-fingerprint finding with it (review M6)", async () => {
    const g: Rule = {
      id: "t.gated", severity: "high", languages: ["javascript"], message: "m",
      "pattern-either": [
        { pattern: "disable($X)", "function-not-contains": ["gated()"] },
        { pattern: "disable($X)", "function-contains": ["gated()"], "if-project-contains": ["setCookie($N, $V)"] },
      ],
    } as Rule;
    // Two functions named f: the same sink text in the same-named function, the same fingerprint.
    const src = "function f() {\n  disable(csrf);\n}\nconst o = { f() { gated(); disable(csrf); } };\n";
    expect((await scan(g, { "cfg.js": src })).map((f) => f.startLine)).toEqual([2]);
    expect((await scan(g, { "cfg.js": src, "a.js": "setCookie('t', v);\n" })).map((f) => f.startLine).sort()).toEqual([2, 4]);
  });
  it("the loader validates it", () => {
    const base = "id: t.x\nseverity: low\nlanguages: [javascript]\nmessage: m\npattern-either:\n";
    const ok = parseRuleFile(base + "  - { pattern: \"foo()\", if-project-contains: [\"bar()\"] }\n", "a.yaml");
    expect(ok.errors).toEqual([]);
    expect(ok.pack!.rules[0]!["pattern-either"]![0]!["if-project-contains"]).toEqual(["bar()"]);
    expect(parseRuleFile(base + "  - { pattern: \"foo()\", if-project-contains: 3 }\n", "a.yaml").errors.length).toBeGreaterThan(0);
  });
});

describe("route guards inherited from a base class in another file (Plan 13 review I5)", () => {
  const r: Rule = {
    id: "t.authz", severity: "medium", languages: ["csharp"], message: "m",
    route: { "requires-guard": "authori[sz]" },
  } as Rule;
  async function scanCs(files: Record<string, string>) {
    const engine = new RuleEngine(pool);
    const results = await Promise.all(Object.entries(files).map(([f, src]) => engine.analyzeFile([r], new Map(), f, "csharp", src, () => {})));
    return applyProjectConditions(results.flatMap((x) => x.findings), results.map((x) => x.facts), [r]).map((f) => `${f.file}:${f.startLine}`);
  }
  const ctrl = "public class AdminController : SecureController {\n  public ActionResult Index() { return View(); }\n}\n";
  it("an [Authorize] on the other file's base (or its base's base) guards the route", async () => {
    expect(await scanCs({
      "Admin.cs": ctrl,
      "Secure.cs": "public abstract class SecureController : RootController { }\n",
      "Root.cs": "[Authorize]\npublic abstract class RootController : Controller { }\n",
    })).toEqual([]);
  });
  it("an unguarded base, a missing base, or two same-named bases that disagree keep the finding", async () => {
    expect(await scanCs({ "Admin.cs": ctrl, "Secure.cs": "public abstract class SecureController : Controller { }\n" })).toEqual(["Admin.cs:2"]);
    expect(await scanCs({ "Admin.cs": ctrl })).toEqual(["Admin.cs:2"]);
    expect(await scanCs({
      "Admin.cs": ctrl,
      "A/Secure.cs": "[Authorize]\npublic abstract class SecureController : Controller { }\n",
      "B/Secure.cs": "public abstract class SecureController : Controller { }\n",
    })).toEqual(["Admin.cs:2"]);
  });
});
