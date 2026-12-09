import { describe, it, expect, afterAll } from "vitest";
import { razorToVirtual, type ViewSpan } from "@scanx-sec/rules-engine";
import { ParserPool } from "@scanx-sec/parser";

const pool = new ParserPool();
afterAll(() => pool.dispose());

/** Synthetic text the pre-processor may add around view code (never view text). */
const SYNTHETIC = [/class __View \{ void __Render\(\) \{/g, /void __R\d+\(\) \{/g, /class __M\d+/g, /\bnull\b/g, /__out\(/g, /__bind\(/g, /Response\.Write\(/g, /void /g, /\}\}\s*$/g, /[;)}]/g];

/**
 * Line identity: the virtual code has the view's line count, and each line's
 * code characters (synthetic wrapper text removed) appear, in order, on the
 * same line of the view. Columns may shift by the synthetic text only.
 */
function expectLineIdentity(view: string, code: string): void {
  const vLines = view.split("\n");
  const cLines = code.split("\n");
  expect(cLines.length).toBe(vLines.length);
  cLines.forEach((c, k) => {
    let rest = c;
    for (const re of SYNTHETIC) rest = rest.replace(re, " ");
    const want = rest.replace(/\s+/g, "");
    const have = vLines[k]!.replace(/\s+/g, "");
    let j = 0;
    for (const ch of want) {
      j = have.indexOf(ch, j);
      expect(j, `line ${k + 1}: '${ch}' of '${c.trim()}' is not view text of '${vLines[k]!.trim()}'`).toBeGreaterThanOrEqual(0);
      j++;
    }
  });
}

async function expectValidCsharp(code: string): Promise<void> {
  const tree = await pool.parse("csharp", code);
  expect(tree).not.toBeNull();
  const err = tree!.rootNode.hasError();
  tree!.delete();
  expect(err, code).toBe(false);
}

const spansOf = (src: string, kind?: ViewSpan["kind"]) => razorToVirtual(src).spans.filter((s) => kind === undefined || s.kind === kind);

describe("razorToVirtual", () => {
  it("keeps line identity and emits valid C# for a realistic view", async () => {
    const view = [
      "@model Shop.Models.ProductViewModel",
      "@using Shop.Helpers",
      "@{",
      "    ViewBag.Title = \"Products\";",
      "    Layout = \"~/Views/Shared/_Layout.cshtml\";",
      "    var s = \"}\";",
      "}",
      "<h2 class=\"@(Model.Active ? \"on\" : \"off\")\">@ViewBag.Title</h2>",
      "<p>Contact ada@example.com or @@handle</p>",
      "@* a comment with @Model.Secret *@",
      "@foreach (var item in Model.Items) {",
      "    <li>@item.Name <span>@item.Price.ToString(\"C\")</span></li>",
      "}",
      "@if (Model.Count > 0) {",
      "    <p>@Model.Count</p>",
      "} else {",
      "    <p>none</p>",
      "}",
      "<script>var n = '@Model.Name';</script>",
      "",
    ].join("\n");
    const vv = razorToVirtual(view);
    expect(vv.problems).toEqual([]);
    expectLineIdentity(view, vv.code);
    await expectValidCsharp(vv.code);
  });

  it("treats @@ and email addresses as markup", () => {
    const vv = razorToVirtual("<p>@@me and ada@example.com</p>\n");
    expect(vv.spans).toEqual([]);
    expect(vv.code).not.toContain("example");
    expect(vv.code).not.toContain("me");
  });

  it("blanks @* *@ comments, including code inside them", () => {
    const vv = razorToVirtual("<p>@* comment with @Model *@</p>\n");
    expect(vv.spans).toEqual([]);
    expect(vv.code).not.toContain("Model");
  });

  it("turns @if / else with nested markup into a C# statement", async () => {
    const view = "@if (x) { <p>@y</p> } else { <p>z</p> }\n";
    const vv = razorToVirtual(view);
    expect(vv.code).toContain("if (x) {");
    expect(vv.code).toContain("__out(y);");
    expect(vv.code).toContain("else {");
    expect(vv.code).not.toContain("z");
    await expectValidCsharp(vv.code);
  });

  it("handles @foreach with markup and an implicit member-call output", async () => {
    const view = "<ul>\n@foreach (var i in Model.Items) { <li>@i.Name</li> }\n</ul>\n";
    const vv = razorToVirtual(view);
    expect(vv.code).toContain("foreach (var i in Model.Items) {");
    expect(vv.code).toContain("__out(i.Name);");
    expect(spansOf(view, "encoded").map((s) => [s.text, s.line])).toEqual([["i.Name", 2]]);
    expectLineIdentity(view, vv.code);
    await expectValidCsharp(vv.code);
  });

  it("does not desync on a brace inside a string in a code block", async () => {
    const view = "@{ var s = \"}\"; var c = '{'; }\n<p>@s</p>\n";
    const vv = razorToVirtual(view);
    expect(vv.problems).toEqual([]);
    expect(vv.code).toContain("var s = \"}\";");
    expect(vv.code).toContain("__out(s);");
    await expectValidCsharp(vv.code);
  });

  it("treats @: lines and <text> blocks as markup inside code", async () => {
    const view = "@{\n  var a = 1;\n  @:Value is @a here\n  <text>plain @a text</text>\n  var b = 2;\n}\n";
    const vv = razorToVirtual(view);
    expect(vv.problems).toEqual([]);
    expect(vv.code).not.toContain("Value");
    expect(vv.code).not.toContain("plain");
    expect(vv.code).toContain("var b = 2;");
    expect(spansOf(view, "encoded").map((s) => s.line)).toEqual([3, 4]);
    expectLineIdentity(view, vv.code);
    await expectValidCsharp(vv.code);
  });

  it("keeps @Html.Raw as a call and records a raw span", () => {
    const vv = razorToVirtual("<div>@Html.Raw(Model.Bio)</div>\n");
    expect(vv.code).toContain("Html.Raw(Model.Bio);");
    expect(vv.spans).toEqual([expect.objectContaining({ kind: "raw", text: "Html.Raw(Model.Bio)", line: 1, column: 5, context: "html" })]);
  });

  it("treats only script blocks of a JavaScript / JSON type as script", () => {
    const ctx = (type: string) => spansOf(`<script${type}>var a = '@x';</script>\n`)[0]!.context;
    expect(ctx("")).toBe("script");
    expect(ctx(" type=\"text/javascript\"")).toBe("script");
    expect(ctx(" type='module'")).toBe("script");
    expect(ctx(" type=\"application/json\"")).toBe("script");
    expect(ctx(" type=\"text/x-kendo-tmpl\"")).toBe("html");
    expect(ctx(" type=\"text/x-template\"")).toBe("html");
    expect(ctx(" type=\"text/html\"")).toBe("html");
    expect(spansOf("<script type=\"text/x-kendo-tmpl\"><p>@x</p></script><script>var b = @y;</script>\n").map((s) => s.context)).toEqual(["html", "script"]);
  });

  it("records a Blazor MarkupString output as raw", async () => {
    const vv = razorToVirtual("<div>@((MarkupString)Bio)</div>\n<div>@(new MarkupString(Bio))</div>\n");
    expect(vv.spans.map((s) => s.kind)).toEqual(["raw", "raw"]);
    expect(vv.code).toContain("__out((MarkupString)Bio);");
    await expectValidCsharp(vv.code);
  });

  it("records HtmlString / MvcHtmlString / IHtmlContent / Json.Serialize and raw ternaries as raw (views depth)", async () => {
    const view = [
      "<div>@(new HtmlString(Model.Bio))</div>",
      "<div>@MvcHtmlString.Create(Model.Bio)</div>",
      "<div>@(new MvcHtmlString(Model.Bio))</div>",
      "<div>@((IHtmlContent)Model.Bio)</div>",
      "<div>@(ok ? Html.Raw(a) : Html.Raw(b))</div>",
      "<div>@(ok ? \"a ? b : c\" : new HtmlString(b))</div>",
      "<script>var m = @Json.Serialize(Model);</script>",
      "<div>@(ok ? \"a\" : \"b\")</div>",
      "<div>@Html.Raw(Model.Bio)</div>",
      "",
    ].join("\n");
    const vv = razorToVirtual(view);
    expect(vv.spans.map((s) => s.kind)).toEqual(["raw", "raw", "raw", "raw", "raw", "raw", "raw", "encoded", "raw"]);
    expect(vv.code).toContain("Html.Raw(Model.Bio);");
    expect(vv.code).toContain("__out(new HtmlString(Model.Bio));");
    await expectValidCsharp(vv.code);
  });

  it("hands inline script blocks to JavaScript as a line-identical virtual file (views depth)", () => {
    const view = [
      "<h1>@Model.Title</h1>",
      "<script>",
      "  var a = '@Model.X';",
      "  document.write(location.hash);",
      "  @if (Model.On) { <text>go(@Model.Id);</text> }",
      "  @{ var n = 1; }",
      "  var g = @(Html.Kendo()",
      "      .Grid());",
      "</script>",
      "<script type=\"text/x-kendo-tmpl\"><p>#= name #</p></script>",
      "<button onclick=\"f('@Model.Y')\">x</button>",
      "",
    ].join("\n");
    const vv = razorToVirtual(view);
    expect(vv.embedded?.map((e) => e.lang)).toEqual(["javascript"]);
    const js = vv.embedded![0]!.code.split("\n");
    expect(js.length).toBe(view.split("\n").length);
    expect(js[0]!.trim()).toBe("");
    expect(js[2]!.trim()).toBe("var a = '__razor_out';");
    expect(js[3]!.trim()).toBe("document.write(location.hash);");
    expect(js[4]!.trim()).toBe("go(__razor_out);");
    expect(js[5]!.trim()).toBe("");
    expect(js[6]!.trim()).toBe("var g = __razor_out");
    expect(js[7]!.trim()).toBe(";");
    expect(js[9]!.trim()).toBe("");
    expect(js[10]!.trim()).toBe("");
    expect(razorToVirtual("<p>@x</p><script src=\"a.js\"></script>\n").embedded).toBeUndefined();
    // review M7: an output longer than the placeholder keeps the columns after it
    const long = razorToVirtual("<script>f(@Model.VeryLongPropertyName); eval(x);</script>\n").embedded![0]!.code;
    expect(long.indexOf("eval")).toBe("<script>f(@Model.VeryLongPropertyName); ".length);
  });

  it("detects script, url-attribute and event-attribute contexts", () => {
    expect(spansOf("<script>var n = '@Model.Name';</script>\n")[0]).toMatchObject({ kind: "encoded", text: "Model.Name", context: "script" });
    expect(spansOf("<a href=\"@Model.Url\">x</a>\n")[0]).toMatchObject({ context: "url-attribute", attribute: "href", data: { attrStart: true } });
    expect(spansOf("<a href=\"/p/@Model.Id\">x</a>\n")[0]).toMatchObject({ context: "url-attribute", data: { attrStart: false } });
    expect(spansOf("<button onclick=\"go('@Model.Id')\">x</button>\n")[0]).toMatchObject({ context: "event-attribute", attribute: "onclick" });
    expect(spansOf("<a href=\"javascript:go('@Model.Id')\">x</a>\n")[0]).toMatchObject({ context: "script" });
    expect(spansOf("<p title=\"@Model.T\">@Model.B</p>\n").map((s) => s.context)).toEqual(["attribute", "html"]);
    expect(spansOf("<style>.a { color: @Model.C }</style>\n")[0]).toMatchObject({ context: "style" });
    expect(spansOf("<script>var a = 1;</script><p>@x</p>\n")[0]).toMatchObject({ context: "html" });
  });

  it("records forms: BeginForm with a token, a GET BeginForm, a tag-helper form, a plain POST form", () => {
    const withToken = spansOf("@using (Html.BeginForm()) {\n  @Html.AntiForgeryToken()\n  <input name=\"a\" />\n}\n", "form");
    expect(withToken).toEqual([expect.objectContaining({ line: 1, data: expect.objectContaining({ method: "post", hasToken: true, tagHelper: false }) })]);
    const get = spansOf("@using (Html.BeginForm(\"A\", \"B\", FormMethod.Get)) { <input /> }\n", "form");
    expect(get[0]!.data).toMatchObject({ method: "get" });
    const th = spansOf("<form asp-action=\"Save\" method=\"post\">\n<input />\n</form>\n", "form");
    expect(th[0]!.data).toMatchObject({ method: "post", tagHelper: true, hasToken: false });
    const plain = spansOf("<form method=\"POST\" action=\"/x\">\n<input />\n</form>\n", "form");
    expect(plain[0]).toMatchObject({ line: 1, data: { method: "post", hasToken: false, tagHelper: false } });
    const noMethod = spansOf("<form action=\"/search\"><input /></form>\n", "form");
    expect(noMethod[0]!.data).toMatchObject({ method: "get" });
    const ajax = spansOf("@using (Ajax.BeginForm(\"Save\", new AjaxOptions { HttpMethod = \"POST\" })) { <input /> }\n", "form");
    expect(ajax[0]!.data).toMatchObject({ method: "post", hasToken: false });
  });

  it("does not take a comment or prose mentioning antiforgery for a token", () => {
    const forms = spansOf("@using (Html.BeginForm()) { @* no antiforgery token here *@ }\n<form method=\"post\"><!-- AntiForgeryToken() --><p>Antiforgery docs</p></form>\n", "form");
    expect(forms.map((f) => f.data!.hasToken)).toEqual([false, false]);
    const hidden = spansOf("<form method=\"post\"><input type=\"hidden\" name=\"__RequestVerificationToken\" /></form>\n", "form");
    expect(hidden[0]!.data!.hasToken).toBe(true);
  });

  it("treats every form of a Razor Page as a tag-helper form unless its token is switched off", () => {
    const forms = spansOf("@page\n<form method=\"post\"></form>\n<form method=\"post\" asp-antiforgery=\"false\"></form>\n", "form");
    expect(forms.map((f) => f.data!.tagHelper)).toEqual([true, false]);
    expect(spansOf("<form method=\"post\"></form>\n", "form")[0]!.data!.tagHelper).toBe(false);
  });

  it("recognises line-1 directives after a UTF-8 BOM (final review I1)", () => {
    const vv = razorToVirtual("﻿@page\n@model IndexModel\n<form method=\"post\"></form>\n");
    expect(vv.spans.find((s) => s.kind === "directive")).toMatchObject({ line: 1, data: { name: "page" } });
    expect(vv.spans.filter((s) => s.kind === "encoded")).toEqual([]);
    expect(vv.spans.find((s) => s.kind === "form")!.data!.tagHelper).toBe(true);
    const m = razorToVirtual("﻿@model X\n<p>@Model.A</p>\n");
    expect(m.spans.map((s) => s.text)).toEqual(["Model.A"]);
    expect(m.code.split("\n")).toHaveLength(3);
  });

  it("treats plain POST forms of an ASP.NET Core view (tag helpers in use) as tag-helper forms (final review M10)", () => {
    const core = spansOf("@inject IFoo Foo\n<form method=\"post\"></form>\n", "form");
    expect(core[0]!.data!.tagHelper).toBe(true);
    const assp = spansOf("<a asp-action=\"Index\">x</a>\n<form method=\"post\"></form>\n", "form");
    expect(assp[0]!.data!.tagHelper).toBe(true);
    const off = spansOf("@inject IFoo Foo\n<form method=\"post\" asp-antiforgery=\"false\"></form>\n", "form");
    expect(off[0]!.data!.tagHelper).toBe(false);
    const mvc5 = spansOf("@model X\n<form method=\"post\"></form>\n", "form");
    expect(mvc5[0]!.data!.tagHelper).toBe(false);
  });

  it("records @page as a directive and blanks the other directives", () => {
    const vv = razorToVirtual("@page \"/counter\"\n@model X\n@inject IFoo Foo\n<p>@Foo.Bar</p>\n");
    expect(vv.spans.find((s) => s.kind === "directive")).toMatchObject({ data: { name: "page" }, line: 1 });
    expect(vv.code).not.toContain("IFoo");
    expect(vv.code).toContain("__out(Foo.Bar);");
  });

  it("handles @section bodies with CSS braces, @helper and @functions blocks", async () => {
    const view = [
      "@section Styles {",
      "  <style> .a { color: red } </style>",
      "  <p>@Model.X</p>",
      "}",
      "@helper Show(string s) {",
      "  <b>@s</b>",
      "}",
      "@functions {",
      "  string Up(string v) { return v.ToUpper(); }",
      "}",
      "<p>@Up(Model.Y)</p>",
      "",
    ].join("\n");
    const vv = razorToVirtual(view);
    expect(vv.problems).toEqual([]);
    expect(spansOf(view, "encoded").map((s) => s.line)).toEqual([3, 6, 11]);
    expect(vv.code).toContain("string Up(string v) { return v.ToUpper(); }");
    expectLineIdentity(view, vv.code);
    await expectValidCsharp(vv.code);
  });

  it("handles Blazor @code blocks and @await expressions", async () => {
    const view = "<p>@await Component.InvokeAsync(\"Menu\")</p>\n@code {\n  private int count;\n  void Inc() { count++; }\n}\n";
    const vv = razorToVirtual(view);
    expect(vv.code).toContain("__out(await Component.InvokeAsync(\"Menu\"));");
    await expectValidCsharp(vv.code);
  });

  it("does not turn markup after a code expression's end into code", () => {
    const vv = razorToVirtual("<p>Hello @Model.Name. Welcome (again)</p>\n");
    expect(vv.spans.map((s) => s.text)).toEqual(["Model.Name"]);
    expect(vv.code).not.toContain("Welcome");
  });

  it("parses nested same-name elements inside a code block", async () => {
    const view = "@if (a) {\n<div><div>@b</div></div>\n var c = 1;\n}\n";
    const vv = razorToVirtual(view);
    expect(vv.code).toContain("var c = 1;");
    expect(vv.code).toContain("__out(b);");
    await expectValidCsharp(vv.code);
  });

  it("turns markup templates inside an expression into null and keeps their outputs as spans (Kendo grids)", async () => {
    const view = [
      "@(Html.Kendo().Grid<Order>()",
      "  .Columns(columns => {",
      "    columns.Template(@<text>",
      "      @Html.ActionLink(\"Don't\", \"Ack\", new { id = item.OrderID })",
      "    </text>).Width(100);",
      "    @*columns.Template(@<text>x</text>);*@",
      "    columns.Bound(c => c.OrderID);",
      "  }))",
      "",
    ].join("\n");
    const vv = razorToVirtual(view);
    expect(vv.problems).toEqual([]);
    expect(vv.code).toContain("columns.Template( null");
    expect(vv.code).not.toContain("ActionLink");
    expect(vv.spans.map((s) => [s.kind, s.line])).toEqual([["encoded", 1], ["encoded", 4]]);
    expectLineIdentity(view, vv.code);
    await expectValidCsharp(vv.code);
  });

  it("handles an @helper declared inside a code block", async () => {
    const view = "@if (a) {\n  <ul></ul>\n  @helper Item(string s)\n  {\n    <li>@s</li>\n  }\n}\n";
    const vv = razorToVirtual(view);
    expect(vv.code).toContain("void Item(string s)");
    await expectValidCsharp(vv.code);
  });

  it("reports an unbalanced @{ and still produces spans", () => {
    const vv = razorToVirtual("<p>@Html.Raw(Model.A)</p>\n@{\n  var x = 1;\n");
    expect(vv.problems.length).toBeGreaterThan(0);
    expect(vv.problems[0]).toMatch(/line 2/);
    expect(vv.spans.some((s) => s.kind === "raw")).toBe(true);
  });
});
