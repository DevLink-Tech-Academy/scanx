import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { razorToVirtual, aspxToVirtual, linkViewSpans, type PreparedView, type ViewSpan } from "@scanx-sec/rules-engine";

/** Prepares a project's views (path -> source) and links them. */
function link(files: Record<string, string>): Map<string, ViewSpan[]> {
  const views: PreparedView[] = Object.entries(files).map(([file, src]) =>
    /\.(aspx|ascx|master)$/i.test(file) ? { file, lang: "aspx", vv: aspxToVirtual(src) } : { file, lang: "razor", vv: razorToVirtual(src) });
  linkViewSpans(views);
  return new Map(views.map((v) => [v.file, v.vv.spans]));
}
const forms = (spans: ViewSpan[] | undefined) =>
  (spans ?? []).filter((s) => s.kind === "form").map((s) => ({ hasToken: s.data?.hasToken, tagHelper: s.data?.tagHelper }));

const POST_FORM = "@using (Html.BeginForm(\"Save\", \"Home\", FormMethod.Post)) {\n  <input name=\"a\" />\n}\n";
const LAYOUT_TOKEN = "<html><body>@Html.AntiForgeryToken()\n@RenderBody()</body></html>\n";

describe("view links: layout / partial / _ViewImports antiforgery context (views depth)", () => {
  it("a _ViewStart layout that emits a token covers the view's forms", () => {
    const out = link({
      "Web/Views/_ViewStart.cshtml": "@{ Layout = \"~/Views/Shared/_Layout.cshtml\"; }\n",
      "Web/Views/Shared/_Layout.cshtml": LAYOUT_TOKEN,
      "Web/Views/Home/Edit.cshtml": POST_FORM,
    });
    expect(forms(out.get("Web/Views/Home/Edit.cshtml"))).toEqual([{ hasToken: true, tagHelper: false }]);
  });

  it("an explicit layout by name resolves through Views/Shared; Layout = null opts out", () => {
    const out = link({
      "Web/Views/_ViewStart.cshtml": "@{ Layout = \"_Layout\"; }\n",
      "Web/Views/Shared/_Layout.cshtml": LAYOUT_TOKEN,
      "Web/Views/Shared/_Plain.cshtml": "<html>@RenderBody()</html>\n",
      "Web/Views/Home/A.cshtml": "@{ Layout = null; }\n" + POST_FORM,
      "Web/Views/Home/B.cshtml": "@{ Layout = \"_Plain\"; }\n" + POST_FORM,
      "Web/Views/Home/C.cshtml": POST_FORM,
    });
    expect(forms(out.get("Web/Views/Home/A.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
    expect(forms(out.get("Web/Views/Home/B.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
    expect(forms(out.get("Web/Views/Home/C.cshtml"))).toEqual([{ hasToken: true, tagHelper: false }]);
  });

  it("a layout token inside the layout's own form (a logout form, directly or in a partial) does not cover the view's forms (live FN fix)", () => {
    const logout = "@using (Html.BeginForm(\"LogOut\", \"Account\", FormMethod.Post)) {\n  @Html.AntiForgeryToken()\n  <button>out</button>\n}\n";
    const out = link({
      "Web/Views/_ViewStart.cshtml": "@{ Layout = \"~/Views/Shared/_Layout.cshtml\"; }\n",
      "Web/Views/Shared/_Layout.cshtml": "<body>@Html.Partial(\"_TopBar\")\n<form method=\"post\" action=\"/x\">@Html.AntiForgeryToken()</form>\n@RenderBody()</body>\n",
      "Web/Views/Shared/_TopBar.cshtml": logout,
      "Web/Views/Home/Edit.cshtml": POST_FORM,
    });
    expect(forms(out.get("Web/Views/Home/Edit.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
  });

  it("review I3/M1: a layout script that only reads the token, or a commented-out / ambiguous layout, does not cover forms", () => {
    const out = link({
      "Web/Views/Shared/_Layout.cshtml": "<body>@RenderBody()<script>$.ajaxSetup({headers:{'RequestVerificationToken': $('input[name=\"__RequestVerificationToken\"]').val()}});</script></body>\n",
      "Web/Views/Shared/_Tok.cshtml": "<body>@Html.AntiForgeryToken() @RenderBody()</body>\n",
      "Web/Views/Home/A.cshtml": "@{ Layout = \"_Layout\"; }\n" + POST_FORM,
      "Web/Views/Home/B.cshtml": "@{\n  //Layout = \"_Tok\";\n  Layout = null;\n}\n" + POST_FORM,
      "Web/Views/Home/C.cshtml": "@{ Layout = \"_Tok\"; if (ajax) { Layout = \"_Layout\"; } }\n" + POST_FORM,
      "Web/Views/Home/D.cshtml": "@{ /* Layout = null; */ Layout = \"_Tok\"; }\n" + POST_FORM,
    });
    expect(forms(out.get("Web/Views/Home/A.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
    expect(forms(out.get("Web/Views/Home/B.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
    expect(forms(out.get("Web/Views/Home/C.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
    expect(forms(out.get("Web/Views/Home/D.cshtml"))).toEqual([{ hasToken: true, tagHelper: false }]);
  });

  it("a layout's own layout and partials count (transitively)", () => {
    const out = link({
      "Web/Views/Shared/_Outer.cshtml": "<html>@Html.Partial(\"_Token\")@RenderBody()</html>\n",
      "Web/Views/Shared/_Token.cshtml": "@Html.AntiForgeryToken()\n",
      "Web/Views/Shared/_Inner.cshtml": "@{ Layout = \"_Outer\"; }\n@RenderBody()\n",
      "Web/Views/Home/X.cshtml": "@{ Layout = \"_Inner\"; }\n" + POST_FORM,
    });
    expect(forms(out.get("Web/Views/Home/X.cshtml"))).toEqual([{ hasToken: true, tagHelper: false }]);
  });

  it("a partial rendered inside the form that emits a token counts; one outside the form does not", () => {
    const inside = "@using (Html.BeginForm()) {\n  @Html.Partial(\"_Fields\")\n}\n<form method=\"post\"><partial name=\"_Fields\" /></form>\n";
    const outside = "@Html.Partial(\"_Fields\")\n@using (Html.BeginForm()) {\n  <input />\n}\n";
    const out = link({
      "Web/Views/Home/_Fields.cshtml": "@Html.AntiForgeryToken()\n<input name=\"a\" />\n",
      "Web/Views/Home/In.cshtml": inside,
      "Web/Views/Home/Out.cshtml": outside,
    });
    expect(forms(out.get("Web/Views/Home/In.cshtml"))).toEqual([{ hasToken: true, tagHelper: false }, { hasToken: true, tagHelper: false }]);
    expect(forms(out.get("Web/Views/Home/Out.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
  });

  it("layout cycles and mutually rendering partials terminate", () => {
    const out = link({
      "Web/Views/Shared/_Layout.cshtml": "@{ Layout = \"_Layout\"; }\n@Html.Partial(\"_A\")\n",
      "Web/Views/Shared/_A.cshtml": "@Html.Partial(\"_B\")\n",
      "Web/Views/Shared/_B.cshtml": "@Html.Partial(\"_A\")\n",
      "Web/Views/Home/X.cshtml": "@{ Layout = \"_Layout\"; }\n@using (Html.BeginForm()) {\n  @Html.Partial(\"_A\")\n}\n",
    });
    expect(forms(out.get("Web/Views/Home/X.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
  });

  it("_ViewImports @addTagHelper makes its folder subtree ASP.NET Core; a sibling folder and asp-antiforgery=false are unaffected", () => {
    const out = link({
      "Core/Views/_ViewImports.cshtml": "@using Core\n@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers\n",
      "Core/Views/Home/Edit.cshtml": "<form method=\"post\"><input /></form>\n<form method=\"post\" asp-antiforgery=\"false\"></form>\n",
      "Other/Views/Home/Edit.cshtml": "<form method=\"post\"><input /></form>\n",
    });
    expect(forms(out.get("Core/Views/Home/Edit.cshtml"))).toEqual([{ hasToken: false, tagHelper: true }, { hasToken: false, tagHelper: false }]);
    expect(forms(out.get("Other/Views/Home/Edit.cshtml"))).toEqual([{ hasToken: false, tagHelper: false }]);
  });

  it("review M11: a Core form with a plain action attribute gets no automatic token (FormTagHelper) unless asp-antiforgery=true or asp-* routing", () => {
    const body = [
      "<form method=\"post\" action=\"/x\"><input /></form>",
      "<form method=\"post\" asp-action=\"Save\"><input /></form>",
      "<form method=\"post\" action=\"/x\" asp-antiforgery=\"true\"><input /></form>",
      "<form method=\"post\"><input /></form>",
      "",
    ].join("\n");
    const out = link({
      "Core/Views/_ViewImports.cshtml": "@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers\n",
      "Core/Views/Home/Edit.cshtml": body,
      "Marker/Views/Home/Edit.cshtml": "@inject IFoo Foo\n" + body,
      "Marker/Pages/Edit.cshtml": "@page\n" + body,
    });
    const want = [
      { hasToken: false, tagHelper: false },
      { hasToken: false, tagHelper: true },
      { hasToken: true, tagHelper: false },
      { hasToken: false, tagHelper: true },
    ];
    expect(forms(out.get("Core/Views/Home/Edit.cshtml"))).toEqual(want);
    expect(forms(out.get("Marker/Views/Home/Edit.cshtml"))).toEqual(want);
    expect(forms(out.get("Marker/Pages/Edit.cshtml"))).toEqual(want);
  });

  it("a Web Forms page whose master page emits a token is covered", () => {
    const out = link({
      "Site.Master": "<head><%= Html.AntiForgeryToken() %></head><asp:ContentPlaceHolder ID=\"Main\" runat=\"server\" />\n",
      "Edit.aspx": "<%@ Page MasterPageFile=\"~/Site.Master\" %>\n<% using (Html.BeginForm()) { %><input /><% } %>\n",
    });
    expect(forms(out.get("Edit.aspx"))).toEqual([{ hasToken: true, tagHelper: false }]);
  });

  it("view-links.ts holds no language names or grammar node types (engine guard)", () => {
    const src = readFileSync(fileURLToPath(new URL("../src/view-links.ts", import.meta.url)), "utf8");
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
    for (const t of ["razor", "aspx", "csharp", "javascript", ".cshtml", "_ViewStart", "Views", "Controller"])
      expect(src, t).not.toContain(t);
  });
});
