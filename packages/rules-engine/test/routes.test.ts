import { describe, it, expect } from "vitest";
import { ParserPool } from "@scanx-sec/parser";
import { routeFacts } from "@scanx-sec/rules-engine";

const pool = new ParserPool();
type Lang = "typescript" | "javascript" | "python" | "java" | "kotlin" | "go" | "php" | "csharp";

/** method list + path + guards per route, in document order. */
async function routes(lang: Lang, src: string) {
  const tree = (await pool.parse(lang as never, src))!;
  return routeFacts(tree.rootNode, lang as never).map((r) => ({ methods: r.methods, path: r.path, guards: r.guards }));
}

describe("route model (Plan 9 Task 2)", () => {
  it("express: middleware between the path and the handler are guards", async () => {
    expect(await routes("javascript", [
      "app.post('/transfer', requireAuth, (req, res) => { res.send(1); });",
      "app.post('/public', (req, res) => { res.send(1); });",
      "router.get('/admin', passport.authenticate('jwt'), adminHandler);",
      "app.listen(3000);",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/transfer", guards: ["requireAuth"] },
      { methods: ["POST"], path: "/public", guards: [] },
      { methods: ["GET"], path: "/admin", guards: ["passport.authenticate"] },
    ]);
  });

  it("express: app.use([path,] mw) guards the routes registered AFTER it on that receiver (and path prefix)", async () => {
    expect(await routes("javascript", [
      "app.post('/early', h);",
      "app.use('/api', requireAuth);",
      "app.use(helmet());",
      "app.post('/api/x', h);",
      "app.post('/other', h);",
      "router.post('/api/y', h);",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/early", guards: [] },
      { methods: ["POST"], path: "/api/x", guards: ["helmet", "requireAuth"] },
      { methods: ["POST"], path: "/other", guards: ["helmet"] },
      { methods: ["POST"], path: "/api/y", guards: [] },
    ]);
  });

  it("flask: route decorator gives methods, other decorators are guards", async () => {
    expect(await routes("python", [
      "@app.route('/transfer', methods=['POST'])",
      "@login_required",
      "def transfer():",
      "    return 1",
      "",
      "@app.route('/public')",
      "def public():",
      "    return 1",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/transfer", guards: ["login_required"] },
      { methods: ["GET"], path: "/public", guards: [] },
    ]);
  });

  it("fastapi: method decorators, and Depends(...) parameters are guards", async () => {
    expect(await routes("python", [
      "@app.post('/items')",
      "def create(item: Item, user = Depends(get_current_user)):",
      "    return item",
      "",
      "@router.get('/health')",
      "def health():",
      "    return 1",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/items", guards: ["get_current_user"] },
      { methods: ["GET"], path: "/health", guards: [] },
    ]);
  });

  // Depth phase 5: the real path lives in urls.py (not resolved), so a decorated view
  // is named by its function (`/delete`) — enough for path-matches heuristics.
  it("django: view method decorators make a route, named by the view function", async () => {
    expect(await routes("python", [
      "@require_POST",
      "@login_required",
      "def delete(request, pk):",
      "    return 1",
      "",
      "@require_http_methods(['GET', 'POST'])",
      "def edit(request):",
      "    return 1",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/delete", guards: ["login_required"] },
      { methods: ["GET", "POST"], path: "/edit", guards: [] },
    ]);
  });

  it("spring: mapping annotations, class prefix, and other annotations as guards", async () => {
    expect(await routes("java", [
      "@RestController",
      "@RequestMapping(\"/api\")",
      "class C {",
      "  @PostMapping(\"/x\")",
      "  @PreAuthorize(\"hasRole('ADMIN')\")",
      "  public String x() { return \"\"; }",
      "  @GetMapping(\"/y\")",
      "  public String y() { return \"\"; }",
      "  @RequestMapping(value = \"/z\", method = RequestMethod.DELETE)",
      "  public String z() { return \"\"; }",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/api/x", guards: ["PreAuthorize", "RestController"] },
      { methods: ["GET"], path: "/api/y", guards: ["RestController"] },
      { methods: ["DELETE"], path: "/api/z", guards: ["RestController"] },
    ]);
  });

  it("spring (kotlin): mapping annotations and guards", async () => {
    expect(await routes("kotlin", [
      "@RestController",
      "class C {",
      "    @PostMapping(\"/x\")",
      "    @PreAuthorize(\"hasRole('ADMIN')\")",
      "    fun x(): String = \"\"",
      "    @GetMapping(\"/y\")",
      "    fun y(): String = \"\"",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/x", guards: ["PreAuthorize", "RestController"] },
      { methods: ["GET"], path: "/y", guards: ["RestController"] },
    ]);
  });

  it("gin and net/http: middleware args, wrapper functions and mux .Methods()", async () => {
    expect(await routes("go", [
      "package p",
      "func setup(r *gin.Engine, mux *mux.Router) {",
      "\tr.POST(\"/transfer\", AuthRequired(), transfer)",
      "\tr.GET(\"/public\", public)",
      "\thttp.HandleFunc(\"/admin\", auth(adminHandler))",
      "\thttp.HandleFunc(\"/open\", openHandler)",
      "\tmux.HandleFunc(\"/x\", xHandler).Methods(\"POST\")",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/transfer", guards: ["AuthRequired"] },
      { methods: ["GET"], path: "/public", guards: [] },
      { methods: ["ANY"], path: "/admin", guards: ["auth"] },
      { methods: ["ANY"], path: "/open", guards: [] },
      { methods: ["POST"], path: "/x", guards: [] },
    ]);
  });

  it("laravel: Route::verb and ->middleware(...)", async () => {
    expect(await routes("php", [
      "<?php",
      "Route::post('/transfer', [C::class, 'transfer'])->middleware('auth');",
      "Route::get('/public', function () { return 1; });",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/transfer", guards: ["auth"] },
      { methods: ["GET"], path: "/public", guards: [] },
    ]);
  });

  it("aspnet: [Http*] attributes, class-level [Authorize], minimal APIs", async () => {
    expect(await routes("csharp", [
      "[Authorize]",
      "public class AdminController : Controller {",
      "  [HttpPost(\"x\")]",
      "  public IActionResult X() { return Ok(); }",
      "  [AllowAnonymous]",
      "  [HttpGet]",
      "  public IActionResult Y() { return Ok(); }",
      "}",
      "public class Startup {",
      "  void Map(WebApplication app) {",
      "    app.MapPost(\"/t\", () => 1).RequireAuthorization();",
      "    app.MapGet(\"/p\", () => 1);",
      "  }",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "x", guards: ["Authorize"] },
      { methods: ["GET"], path: "/Admin/Y", guards: ["AllowAnonymous", "Authorize"] },
      { methods: ["POST"], path: "/t", guards: ["RequireAuthorization"] },
      { methods: ["GET"], path: "/p", guards: [] },
    ]);
  });

  it("aspnet: convention-routed controller actions (no [Http*]) are GET routes at /{controller}/{action} (Plan 13)", async () => {
    expect(await routes("csharp", [
      "public class AdminController : Controller {",
      "  public ActionResult UserEdit(int id) { return View(); }",
      "  [Authorize(Roles = \"Admin\")]",
      "  public ActionResult Index() { return View(); }",
      "  [HttpPost]",
      "  public ActionResult Save(string x) { return View(); }",
      "  [NonAction]",
      "  public void Helper() { }",
      "  private void Hidden() { }",
      "  public static void Util() { }",
      "}",
      "public class Helper { public void NotAnAction() { } }",
      "public class UserController { public void NotRoutable(string q) { } }",
    ].join("\n"))).toEqual([
      { methods: ["GET"], path: "/Admin/UserEdit", guards: [] },
      { methods: ["GET"], path: "/Admin/Index", guards: ["Authorize"] },
      { methods: ["POST"], path: "/Admin/Save", guards: [] },
    ]);
  });

  it("aspnet: class attributes of a same-file base controller are inherited (Plan 13 review I5)", async () => {
    expect(await routes("csharp", [
      "namespace App {",
      "  [Authorize]",
      "  public abstract class SecureController : Controller { }",
      "  public class MidController : SecureController { }",
      "  public class AdminController : MidController {",
      "    public ActionResult Index() { return View(); }",
      "    [HttpPost(\"save\")]",
      "    public ActionResult Save() { return View(); }",
      "  }",
      "  public class OpenController : Controller {",
      "    public ActionResult Index() { return View(); }",
      "  }",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["GET"], path: "/Admin/Index", guards: ["Authorize"] },
      { methods: ["POST"], path: "save", guards: ["Authorize"] },
      { methods: ["GET"], path: "/Open/Index", guards: [] },
    ]);
  });

  it("aspnet: a method-level [Route] is an attribute route (any verb, modelled GET), not a convention route (Plan 13 minor)", async () => {
    expect(await routes("csharp", [
      "[Route(\"api/items\")]",
      "public class ItemsController : Controller {",
      "  [Route(\"list\")]",
      "  public ActionResult List() { return View(); }",
      "  [HttpPost]",
      "  [Route(\"save\")]",
      "  public ActionResult Save() { return View(); }",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["GET"], path: "api/items/list", guards: [] },
      { methods: ["POST"], path: "api/items/save", guards: [] },
    ]);
  });

  it("aspnet: [ActionName] names the conventional action (Plan 13 minor)", async () => {
    expect(await routes("csharp", [
      "public class UsersController : Controller {",
      "  [HttpPost, ActionName(\"Delete\")]",
      "  public ActionResult DeleteConfirmed(int id) { return View(); }",
      "  [ActionName(\"list-all\")]",
      "  public ActionResult ListAll() { return View(); }",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/Users/Delete", guards: ["ActionName"] },
      { methods: ["GET"], path: "/Users/list-all", guards: ["ActionName"] },
    ]);
  });

  it("aspnet: [AcceptVerbs] sets the route's methods, by string or HttpVerbs flags (Plan 13 minor)", async () => {
    expect(await routes("csharp", [
      "public class FormsController : Controller {",
      "  [AcceptVerbs(HttpVerbs.Post)]",
      "  public ActionResult A() { return View(); }",
      "  [AcceptVerbs(\"PUT\", \"DELETE\")]",
      "  public ActionResult B() { return View(); }",
      "  [AcceptVerbs(HttpVerbs.Get | HttpVerbs.Post)]",
      "  [Route(\"c\")]",
      "  public ActionResult C() { return View(); }",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/Forms/A", guards: [] },
      { methods: ["PUT", "DELETE"], path: "/Forms/B", guards: [] },
      { methods: ["GET", "POST"], path: "c", guards: [] },
    ]);
  });

  it("aspnet: convention routing skips overrides, abstract/generic controllers and [ApiController]s; ControllerBase counts (Plan 13 review I6)", async () => {
    expect(await routes("csharp", [
      "public class HomeController : Controller {",
      "  public override void OnActionExecuting(ActionExecutingContext c) { }",
      "  public ActionResult Index() { return View(); }",
      "}",
      "public abstract class BaseController : Controller { public ActionResult Shared() { return View(); } }",
      "public class CrudController<T> : Controller { public ActionResult List() { return View(); } }",
      "[ApiController]",
      "public class ApiThingsController : ControllerBase { public IActionResult Helper() { return Ok(); } }",
      "public class ReportsController : ControllerBase { public IActionResult Run() { return Ok(); } }",
    ].join("\n"))).toEqual([
      { methods: ["GET"], path: "/Home/Index", guards: [] },
      { methods: ["GET"], path: "/Reports/Run", guards: [] },
    ]);
  });

  it("gin: Group(prefix, mw) prefixes and guards its members, nested; r.Use(mw) guards later routes", async () => {
    expect(await routes("go", [
      "package main", "func main() {",
      '	r.Use(Logger())',
      '	admin := r.Group("/admin", AuthRequired())',
      '	admin.POST("/users", create)',
      '	v1 := admin.Group("/v1")',
      '	v1.GET("/x", show)',
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/admin/users", guards: ["AuthRequired", "Logger"] },
      { methods: ["GET"], path: "/admin/v1/x", guards: ["AuthRequired", "Logger"] },
    ]);
  });
  it("net/http: a Go 1.22 method prefix in the pattern sets the method", async () => {
    expect(await routes("go", 'package main\nfunc main() {\n	mux.HandleFunc("POST /items", create)\n	mux.HandleFunc("/", index)\n}\n')).toEqual([
      { methods: ["POST"], path: "/items", guards: [] },
      { methods: ["ANY"], path: "/", guards: [] },
    ]);
  });
  it("laravel: Route::group([middleware, prefix], fn) and Route::middleware(...)->prefix(...)->group(fn)", async () => {
    expect(await routes("php", [
      "<?php",
      "Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {",
      "    Route::post('/users', [UserController::class, 'store']);",
      "});",
      "Route::middleware(['auth', 'verified'])->prefix('api')->group(function () {",
      "    Route::get('/me', function () { return 1; });",
      "});",
      "Route::post('/open', [OpenController::class, 'store']);",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "admin/users", guards: ["auth"] },
      { methods: ["GET"], path: "api/me", guards: ["auth", "verified"] },
      { methods: ["POST"], path: "/open", guards: [] },
    ]);
  });
  it("aspnet minimal: MapGroup(prefix).RequireAuthorization() guards its members", async () => {
    expect(await routes("csharp", [
      "var app = builder.Build();",
      'var api = app.MapGroup("/api").RequireAuthorization();',
      'api.MapPost("/x", () => 1);',
      'app.MapPost("/y", () => 1);',
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/api/x", guards: ["RequireAuthorization"] },
      { methods: ["POST"], path: "/y", guards: [] },
    ]);
  });
  it("express: app.use(prefix, ...mw, router) mounts a same-file router under the prefix with those guards", async () => {
    expect(await routes("javascript", [
      "router.post('/users', h);",
      "app.use('/admin', requireLogin, router);",
      "app.post('/admin/x', h);",
      "app.post('/y', h);",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/admin/users", guards: ["requireLogin"] },
      { methods: ["POST"], path: "/admin/x", guards: ["requireLogin"] },
      { methods: ["POST"], path: "/y", guards: [] },
    ]);
  });
  it("slim: ->add(...) on the route, its group and $app->add(...) record each argument's identity (arg-guard), not the name add", async () => {
    expect(await routes("php", [
      "<?php",
      "$app->add(new Slim\\Middleware\\ContentLengthMiddleware());",
      "$app->post('/a', function ($q, $r) { return $r; })->add(new AuthMiddleware());",
      "$app->post('/b', function ($q, $r) { return $r; })->add($authMw);",
      "$app->post('/c', function ($q, $r) { return $r; })->add(JwtAuthentication::class);",
      "$app->group('/api', function ($g) {",
      "  $app->post('/d', function ($q, $r) { return $r; });",
      "})->add(new CorsMiddleware());",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/a", guards: ["AuthMiddleware", "ContentLengthMiddleware"] },
      { methods: ["POST"], path: "/b", guards: ["ContentLengthMiddleware", "authMw"] },
      { methods: ["POST"], path: "/c", guards: ["ContentLengthMiddleware", "JwtAuthentication"] },
      { methods: ["POST"], path: "/api/d", guards: ["ContentLengthMiddleware", "CorsMiddleware"] },
    ]);
  });
  it("ktor: `x.routing { }` is a routing context; a Route RETURN type is not a Route receiver (final review M10)", async () => {
    expect(await routes("kotlin", [
      "fun Application.other() {",
      "  application.routing { post(\"/admin/users\") { call.respond(\"ok\") } }",
      "}",
      "fun Route.api() { post(\"/items\") { call.respond(\"ok\") } }",
      "fun build(client: Builder): Route {",
      "  return client.make { post(\"/not-a-route\") { body() } }",
      "}",
    ].join("\n"))).toEqual([
      { methods: ["POST"], path: "/admin/users", guards: [] },
      { methods: ["POST"], path: "/items", guards: [] },
    ]);
  });
  it("a file with no registrations yields no routes", async () => {
    expect(await routes("typescript", "const x = 1;\n")).toEqual([]);
  });
});

describe("no-hardcoding ratchet (routes.ts)", () => {
  it("quotes no grammar node type and names no framework API", async () => {
    const { readFile } = await import("node:fs/promises");
    const code = await readFile(new URL("../src/routes.ts", import.meta.url), "utf8");
    expect(code).not.toMatch(/["'`][a-z][a-z0-9]*(?:_[a-z0-9]+)+["'`]/);
    for (const api of [
      "HandleFunc", "Route::", "app.post", "PostMapping", "HttpPost", "Depends",
      "before_action", "skip_before_action", "resources", "protect_from_forgery",
    ]) expect(code).not.toContain(api);
  });

  it("quotes none of Ruby's single-word node types (spec §9.3)", async () => {
    const { readFile } = await import("node:fs/promises");
    const code = await readFile(new URL("../src/routes.ts", import.meta.url), "utf8");
    // mostly single words, which the snake_case scan above cannot see
    for (const t of [
      "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
      "hash", "string", "constant", "regex", "heredoc_beginning", "element_reference",
    ]) {
      for (const q of ['"', "'", "`"]) {
        // the one documented exception (spec §9.3): `spec.kind === "call"`,
        // the CallRouteSpec discriminant
        if (`${q}${t}${q}` === '"call"') continue;
        expect(code, `routes.ts must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
  });
});
