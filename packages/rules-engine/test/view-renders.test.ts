import { describe, it, expect, afterAll } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import {
  RuleEngine, loadRuleFiles, getLanguageSupport, resolveViewModels, razorToVirtual, emptyFacts,
  type FileFacts, type PreparedView, type ViewRenderFact,
} from "@scanx-sec/rules-engine";

const pack = (f: string) => readFileSync(fileURLToPath(new URL(`../../rules/csharp/${f}`, import.meta.url)), "utf8");
const { rules, extraSources } = loadRuleFiles([{ file: "base.yaml", text: pack("base.yaml") }, { file: "views.yaml", text: pack("views.yaml") }]);
const pool = new ParserPool();
const engine = new RuleEngine(pool);
afterAll(() => { engine.dispose(); pool.dispose(); });

const CONTROLLER = [
  "public class HomeController : Controller {",
  "  public ActionResult Index(string q) { return View(new Vm { Q = q }); }",
  "  public ActionResult About(int id) { return View(db.Find(id)); }",
  "  public ActionResult Search() { return View(\"Results\", Request.QueryString[\"x\"]); }",
  "  public ActionResult Part() { return PartialView(\"_Row\", items); }",
  "  [ActionName(\"Home\")] public ActionResult Start() => View();",
  "  public ActionResult Other() { return this.View(\"~/Views/Shared/Other.cshtml\"); }",
  "}",
  "[Area(\"Admin\")]",
  "public class UsersController : Controller {",
  "  public IActionResult List(string name) { var m = repo.All(); return View(m); }",
  "}",
  "",
].join("\n");

const PAGES = [
  "public class SearchModel : PageModel {",
  "  public List<Item> Results { get; set; }",
  "  public void OnGet(string q) { Results = Find(q); }",
  "}",
  "",
].join("\n");

const renders = async (file: string, src: string): Promise<ViewRenderFact[]> =>
  (await engine.analyzeFile(rules, extraSources, file, "csharp", src, () => {})).facts.viewRenders ?? [];

describe("controller -> view render facts (views depth)", () => {
  it("the C# executor finds View / PartialView renders with their view name, controller and area", async () => {
    const r = await renders("Web/Controllers/HomeController.cs", CONTROLLER);
    expect(r.map((x) => [x.line, x.render.view, x.render.controller, x.render.area ?? null, x.tainted])).toEqual([
      [2, "Index", "Home", null, true],
      [3, "About", "Home", null, false],
      [4, "Results", "Home", null, true],
      [5, "_Row", "Home", null, false],
      [6, "Home", "Home", null, false],
      [7, "~/Views/Shared/Other.cshtml", "Home", null, false],
      [11, "List", "Users", "Admin", false],
    ]);
  });

  it("takes the area from an Areas/<name>/ path", async () => {
    const r = await renders("Web/Areas/Ops/Controllers/JobsController.cs", "public class JobsController : Controller { public ActionResult Index() { return View(); } }\n");
    expect(r.map((x) => x.render.area)).toEqual(["Ops"]);
  });

  it("a Razor Page model: tainted when a handler parameter reaches a property, or a property is bound", async () => {
    const tainted = await renders("Web/Pages/Search.cshtml.cs", PAGES);
    expect(tainted.map((x) => [x.render.page, x.render.view, x.tainted])).toEqual([[true, "Web/Pages/Search.cshtml", true]]);
    const clean = await renders("Web/Pages/Item.cshtml.cs", "public class ItemModel : PageModel {\n  public Item Item { get; set; }\n  public void OnGet(int id) { Item = db.Find(id); }\n}\n");
    expect(clean.map((x) => x.tainted)).toEqual([false]);
    const bound = await renders("Web/Pages/Edit.cshtml.cs", "public class EditModel : PageModel {\n  [BindProperty] public Item Item { get; set; }\n  public void OnGet() { }\n}\n");
    expect(bound.map((x) => x.tainted)).toEqual([true]);
  });

  it("review C1/I2/M5: a model whose field is set, a local-function render, a helper-method render, a backslash path", async () => {
    const src = [
      "public class MemController : Controller {",
      "  public ActionResult Mem(string q) { var vm = new Vm(); vm.Name = q; return View(vm); }",
      "  public ActionResult Loc(string q) { ActionResult F() => View(\"Loc\", q); return F(); }",
      "  public ActionResult Show(string q) => Render(q);",
      "  private ActionResult Render(string m) => View(\"Show\", m);",
      "  private ActionResult Fixed() => View(\"Fixed\", db.Load());",
      "  public ActionResult Clean() { var vm = new Vm(); vm.Name = \"x\"; return View(vm); }",
      "}",
      "",
    ].join("\n");
    const r = await renders("Web/Controllers/MemController.cs", src);
    expect(r.map((x) => [x.render.view, x.tainted])).toEqual([["Mem", true], ["Loc", true], ["Show", true], ["Fixed", false], ["Clean", false]]);
    const page = await renders("Web\\Areas\\Ops\\Pages\\Search.cshtml.cs", PAGES);
    expect(page.map((x) => x.render.view)).toEqual(["Web/Areas/Ops/Pages/Search.cshtml"]);
  });

  it("a file with no controller or page model contributes no render facts", async () => {
    expect(await renders("Web/Services/Svc.cs", "public class Svc { public object View(string a) { return a; } public void M(string q) { View(q); } }\n")).toEqual([]);
  });
});

describe("resolveViewModels (views depth)", () => {
  const views = (files: string[]): PreparedView[] => files.map((file) => ({ file, lang: "razor", vv: razorToVirtual("<p>@Model.A</p>\n") }));
  const fact = (file: string, r: ViewRenderFact[]): FileFacts => ({ ...emptyFacts(file, "csharp"), viewRenders: r });
  const R = (view: string, controller: string, tainted: boolean, extra: object = {}): ViewRenderFact => ({ render: { view, controller, ...extra }, line: 1, tainted });

  it("resolves conventional, shared, explicit, area and page views; any tainted render wins", () => {
    const vs = views([
      "Web/Views/Home/Index.cshtml", "Web/Views/Home/About.cshtml", "Web/Views/Shared/Results.cshtml",
      "Web/Views/Shared/Other.cshtml", "Web/Areas/Admin/Views/Users/List.cshtml", "Web/Pages/Search.cshtml",
      "Other/Views/Home/Index.cshtml", "Web/Views/Home/Never.cshtml",
    ]);
    const facts = [
      fact("Web/Controllers/HomeController.cs", [
        R("Index", "Home", false), R("Index", "Home", true), R("About", "Home", false), R("Results", "Home", true),
        R("~/Views/Shared/Other.cshtml", "Home", false),
      ]),
      fact("Web/Areas/Admin/Controllers/UsersController.cs", [R("List", "Users", false, { area: "Admin" })]),
      fact("Web/Pages/Search.cshtml.cs", [R("Web/Pages/Search.cshtml", "", true, { page: true })]),
    ];
    const m = resolveViewModels(facts, vs);
    expect(Object.fromEntries([...m].sort())).toEqual({
      "Web/Areas/Admin/Views/Users/List.cshtml": false,
      "Web/Pages/Search.cshtml": true,
      "Web/Views/Home/About.cshtml": false,
      "Web/Views/Home/Index.cshtml": true,
      "Web/Views/Shared/Other.cshtml": false,
      "Web/Views/Shared/Results.cshtml": true,
    });
  });

  it("review I1/M2/M3: a view-rendered partial is not clean; area views never fall back to Views/<Controller>; a render stays in its project", () => {
    const vs: PreparedView[] = [
      { file: "Web/Views/Home/Index.cshtml", lang: "razor", vv: razorToVirtual("@Html.Partial(\"_Row\", Model)\n") },
      { file: "Web/Views/Home/_Row.cshtml", lang: "razor", vv: razorToVirtual("<p>@Model.A</p>\n") },
      { file: "Web/Views/Users/Only.cshtml", lang: "razor", vv: razorToVirtual("<p>@Model.A</p>\n") },
      { file: "Views/Home/About.cshtml", lang: "razor", vv: razorToVirtual("<p>@Model.A</p>\n") },
    ];
    const m = resolveViewModels([
      fact("Web/Controllers/HomeController.cs", [R("_Row", "Home", false)]),
      fact("Web/Areas/Admin/Controllers/UsersController.cs", [R("Only", "Users", false, { area: "Admin" })]),
      fact("Other/Controllers/HomeController.cs", [R("About", "Home", false)]),
    ], vs);
    expect(Object.fromEntries(m)).toEqual({});
  });

  it("the view executors declare how renders resolve", () => {
    expect(typeof getLanguageSupport("razor")?.view?.renderTargets).toBe("function");
    expect(typeof getLanguageSupport("csharp")?.viewRenders).toBe("function");
  });
});
