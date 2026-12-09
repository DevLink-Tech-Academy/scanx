import { describe, it, expect } from "vitest";
import { ParserPool } from "@scanx-sec/parser";
import { RuleEngine, parseRuleFile, type Rule } from "@scanx-sec/rules-engine";

const pool = new ParserPool();
type Lang = "csharp" | "kotlin" | "python" | "java";
const rule = (lang: Lang, sink: string): Rule => ({
  id: "t.inj", severity: "high", languages: [lang], message: "m",
  taint: { sources: [], sinks: [{ pattern: sink }], routeParams: true },
}) as Rule;
async function lines(lang: Lang, sink: string, src: string) {
  return (await new RuleEngine(pool).runRules([rule(lang, sink)], new Map(), "f", lang as never, src, () => {}))
    .map((f) => f.startLine);
}

describe("route-handler parameters as taint sources (Plan 12 Task 1)", () => {
  it("csharp: a bound action parameter is a source; framework-injected ones are not", async () => {
    const src = [
      "[ApiController]",
      "public class C : ControllerBase {",
      "  [HttpPost]",
      "  public IActionResult A(ReportDto dto, CancellationToken ct) {",
      "    Exec(\"x\" + dto.TableName);",
      "    Exec(ct.ToString());",
      "    return Ok();",
      "  }",
      "  [HttpPost(\"b\")]",
      "  public IActionResult B([FromServices] IReportRepository repo, ILogger<C> log) {",
      "    Exec(repo.Name);",
      "    Exec(log.ToString());",
      "    return Ok();",
      "  }",
      "  public void NotAnAction(ReportDto dto) { Exec(dto.TableName); }",
      "}",
    ].join("\n");
    expect(await lines("csharp", "Exec($DATA)", src)).toEqual([5]);
  });
  it("csharp: the trace starts at the parameter", async () => {
    const src = "public class C : ControllerBase {\n  [HttpGet]\n  public IActionResult A(string q) {\n    Exec(q);\n    return Ok();\n  }\n}\n";
    const [f] = await new RuleEngine(pool).runRules([rule("csharp", "Exec($DATA)")], new Map(), "f", "csharp" as never, src, () => {});
    expect(f!.trace![0]).toMatchObject({ line: 3, note: "source" });
  });
  it("kotlin spring: bound parameters are sources; Principal is not", async () => {
    const src = [
      "@RestController",
      "class K {",
      "    @PostMapping(\"/a\")",
      "    fun a(@RequestBody dto: Dto, principal: java.security.Principal) {",
      "        exec(dto.name)",
      "        exec(principal.name)",
      "    }",
      "}",
    ].join("\n");
    expect(await lines("kotlin", "exec($DATA)", src)).toEqual([5]);
  });
  it("java spring: implicitly bound parameters are sources; HttpServletResponse is not", async () => {
    const src = [
      "@RestController",
      "class J {",
      "  @PostMapping(\"/a\")",
      "  public void a(String q, HttpServletResponse resp) {",
      "    exec(q);",
      "    exec(resp.getStatus());",
      "  }",
      "}",
    ].join("\n");
    expect(await lines("java", "exec($DATA)", src)).toEqual([5]);
  });
  it("java: the authenticated user injected by a Current* annotation is not a source", async () => {
    const src = [
      "@RestController",
      "class J {",
      "  @GetMapping(\"/p\")",
      "  public void p(@RequestParam String text, @CurrentUsername String username, @CurrentSecurityContext Object ctx) {",
      "    exec(text);",
      "    exec(username);",
      "    exec(ctx.toString());",
      "  }",
      "}",
    ].join("\n");
    expect(await lines("java", "exec($DATA)", src)).toEqual([5]);
  });
  it("fastapi: body models are sources; Depends(...) parameters are not", async () => {
    const src = [
      "@app.post(\"/a\")",
      "def a(item: Item, db: Session = Depends(get_db)):",
      "    exec(item.name)",
      "    exec(db.x)",
      "",
    ].join("\n");
    expect(await lines("python", "exec($DATA)", src)).toEqual([3]);
  });
});

describe("route-params loader validation (Plan 12 Task 1)", () => {
  const base = "id: t.x\nseverity: high\nlanguages: [csharp]\nmessage: m\n";
  it("accepts { route-params: true } in taint.sources", () => {
    const { pack, errors } = parseRuleFile(base + "taint:\n  sources:\n    - { route-params: true }\n  sinks:\n    - { pattern: \"Exec($DATA)\" }\n", "a.yaml");
    expect(errors.filter((e) => e.level !== "warning")).toEqual([]);
    expect(pack!.rules[0]!.taint!.routeParams).toBe(true);
  });
  it("rejects it as a sink and as a rule-level key", () => {
    expect(parseRuleFile(base + "taint:\n  sources: []\n  sinks:\n    - { route-params: true }\n", "a.yaml").errors.length).toBeGreaterThan(0);
    expect(parseRuleFile(base + "route-params: true\ntaint:\n  sources: []\n  sinks:\n    - { pattern: \"Exec($DATA)\" }\n", "a.yaml").errors.length).toBeGreaterThan(0);
  });
});

describe("route-handler parameter exclusions (Plan 12 final review I1–I3)", () => {
  it("I1 csharp: typed scalar ids and DI-inferred interfaces are not sources; strings and bindable collections are", async () => {
    const src = [
      "public class C : ControllerBase {",
      "  [HttpGet(\"{id}\")]",
      "  public IActionResult A(int id, Guid g, long? n, DateTime d, string name, IMemoryCache cache, IMediator mediator, IEnumerable<string> tags) {",
      "    Exec(\"x\" + id);",
      "    Exec(\"x\" + g);",
      "    Exec(\"x\" + n);",
      "    Exec(\"x\" + d);",
      "    Exec(\"x\" + cache.Get(\"k\"));",
      "    Exec(\"x\" + mediator.Name);",
      "    Exec(\"x\" + name);",
      "    Exec(\"x\" + tags);",
      "    return Ok();",
      "  }",
      "}",
    ].join("\n");
    expect(await lines("csharp", "Exec($DATA)", src)).toEqual([10, 11]);
  });
  it("I1 java / kotlin / python: typed scalar ids are not sources", async () => {
    const java = "@RestController\nclass C {\n  @GetMapping(\"/a/{id}\")\n  String a(@PathVariable Long id, @RequestParam int n, @RequestParam String q) {\n    exec(\"x\" + id);\n    exec(\"x\" + n);\n    exec(\"x\" + q);\n    return \"\";\n  }\n}\n";
    expect(await lines("java", "exec($DATA)", java)).toEqual([7]);
    const kt = "@RestController\nclass C {\n    @GetMapping(\"/a/{id}\")\n    fun a(@PathVariable id: Long, q: String): String {\n        exec(\"x\" + id)\n        exec(\"x\" + q)\n        return \"\"\n    }\n}\n";
    expect(await lines("kotlin", "exec($DATA)", kt)).toEqual([6]);
    const py = "@app.get(\"/items/{item_id}\")\ndef read(item_id: int, q: str):\n    execute(\"x\" + str(item_id))\n    execute(\"x\" + q)\n";
    expect(await lines("python", "execute($DATA)", py)).toEqual([4]);
  });
  it("I2 fastapi: Annotated[T, Depends(...)] parameters are not sources", async () => {
    const src = [
      "@app.post(\"/a\")",
      "def a(db: Annotated[Session, Depends(get_db)], user: Annotated[User, Security(current_user)], q: str):",
      "    execute(\"x\" + user.name)",
      "    execute(\"x\" + db.url)",
      "    execute(\"x\" + q)",
    ].join("\n");
    expect(await lines("python", "execute($DATA)", src)).toEqual([5]);
  });
  it("I3 csharp: a [From*]-bound parameter is a source outside the route model", async () => {
    const src = [
      "public class SearchEndpoints {",
      "  public IActionResult Search([FromQuery] string q, string other) {",
      "    Exec(\"x\" + q);",
      "    Exec(\"x\" + other);",
      "    return View();",
      "  }",
      "}",
    ].join("\n");
    expect(await lines("csharp", "Exec($DATA)", src)).toEqual([3]);
  });
  it("Plan 13 csharp: every parameter of a convention-routed controller action is a source", async () => {
    const src = [
      "public class HomeController : Controller {",
      "  public ActionResult Details(string name, int id) {",
      "    Exec(\"x\" + name);",
      "    Exec(\"x\" + id);",
      "    return View();",
      "  }",
      "}",
    ].join("\n");
    expect(await lines("csharp", "Exec($DATA)", src)).toEqual([3]);
  });
});

describe("param-annotation sources skip typed scalars (FP tuning R1)", () => {
  const annRule = (scalar = false): Rule => ({
    id: "t.ann", severity: "high", languages: ["java"], message: "m",
    taint: {
      sources: [], paramAnnotations: ["RequestParam", "PathVariable", "RequestBody"],
      sinks: [{ pattern: "exec($DATA)" }], ...(scalar ? { scalarTaint: true } : {}),
    },
  }) as Rule;
  const annLines = async (src: string, scalar = false) =>
    (await new RuleEngine(pool).runRules([annRule(scalar)], new Map(), "f", "java" as never, src, () => {})).map((f) => f.startLine);
  // Not a route handler the route model knows: only the annotation path seeds these.
  const src = [
    "class S {",
    "  void a(@PathVariable UUID orgId, @RequestParam Short year, @RequestParam boolean flag, @RequestParam List<Short> years,",
    "         @RequestParam Optional<Long> since, @RequestParam Set<java.util.UUID> ids, @RequestParam LocalDate day,",
    "         @RequestParam String q, @RequestParam Map<String, String> m, @RequestBody Dto dto, @RequestParam List<String> names, @RequestParam Foo<Short> foo) {",
    "    exec(\"x\" + orgId);",
    "    exec(\"x\" + year);",
    "    exec(\"x\" + flag);",
    "    exec(\"x\" + years);",
    "    exec(\"x\" + since);",
    "    exec(\"x\" + ids);",
    "    exec(\"x\" + day);",
    "    exec(\"x\" + q);",
    "    exec(\"x\" + m);",
    "    exec(\"x\" + dto.name());",
    "    exec(\"x\" + names);",
    "    exec(\"x\" + foo);",
    "  }",
    "}",
  ].join("\n");
  it("UUID / Short / boolean / LocalDate and List<Short> / Optional<Long> / Set<UUID> are not sources; String, Map, DTO, List<String> and unknown generics are", async () => {
    expect(await annLines(src)).toEqual([12, 13, 14, 15, 16]);
  });
  it("byte / char arrays and List<Byte> / List<Character> are payloads, not scalars (review I1)", async () => {
    const s = [
      "class S {",
      "  void a(@RequestBody byte[] body, @RequestParam char[] chars, @RequestParam Byte[] boxed, @RequestParam List<Byte> bytes, @RequestParam List<Character> cs, @RequestParam int[] ns) {",
      "    exec(\"x\" + body);",
      "    exec(\"x\" + chars);",
      "    exec(\"x\" + boxed);",
      "    exec(\"x\" + bytes);",
      "    exec(\"x\" + cs);",
      "    exec(\"x\" + ns);",
      "  }",
      "}",
    ].join("\n");
    expect(await annLines(s)).toEqual([3, 4, 5, 6, 7]);
  });
  it("a rule with scalar-taint (sizes, counts) keeps typed scalar parameters", async () => {
    expect(await annLines(src, true)).toEqual([5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  });
  it("route handlers drop List<Short> / Optional<Long> too", async () => {
    const h = "@RestController\nclass C {\n  @GetMapping(\"/a\")\n  String a(List<Short> ys, Optional<Long> since, List<String> names) {\n    exec(\"x\" + ys);\n    exec(\"x\" + since);\n    exec(\"x\" + names);\n    return \"\";\n  }\n}\n";
    expect(await lines("java", "exec($DATA)", h)).toEqual([7]);
  });
  it("loader: taint.scalar-taint must be a boolean and is carried on the rule", () => {
    const base = "id: t.x\nseverity: high\nlanguages: [java]\nmessage: m\ntaint:\n  sources:\n    - { param-annotation: RequestParam }\n  sinks:\n    - { pattern: \"exec($DATA)\" }\n";
    const ok = parseRuleFile(base + "  scalar-taint: true\n", "a.yaml");
    expect(ok.errors.filter((e) => e.level !== "warning")).toEqual([]);
    expect(ok.pack!.rules[0]!.taint!.scalarTaint).toBe(true);
    expect(parseRuleFile(base + "  scalar-taint: yes-please\n", "a.yaml").errors.filter((e) => e.level !== "warning").length).toBeGreaterThan(0);
  });
});
