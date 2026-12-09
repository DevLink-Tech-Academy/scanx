import { describe, it, expect, afterAll } from "vitest";
import { aspxToVirtual } from "@scanx-sec/rules-engine";
import { ParserPool } from "@scanx-sec/parser";

const pool = new ParserPool();
afterAll(() => pool.dispose());

const SYNTHETIC = [/class __View \{ void __Render\(\) \{/g, /void __R\d+\(\) \{/g, /class __M\d+/g, /__out\(/g, /__bind\(/g, /Response\.Write\(/g, /\}\}\s*$/g, /[;)}{]/g];

function expectLineIdentity(view: string, code: string): void {
  const vLines = view.split("\n");
  const cLines = code.split("\n");
  expect(cLines.length).toBe(vLines.length);
  cLines.forEach((c, k) => {
    let rest = c;
    for (const re of SYNTHETIC) rest = rest.replace(re, " ");
    const have = vLines[k]!.replace(/\s+/g, "");
    let j = 0;
    for (const ch of rest.replace(/\s+/g, "")) {
      j = have.indexOf(ch, j);
      expect(j, `line ${k + 1}: '${ch}' of '${c.trim()}'`).toBeGreaterThanOrEqual(0);
      j++;
    }
  });
}

async function expectValidCsharp(code: string): Promise<void> {
  const tree = await pool.parse("csharp", code);
  const err = tree!.rootNode.hasError();
  tree!.delete();
  expect(err, code).toBe(false);
}

describe("aspxToVirtual", () => {
  const page = [
    "<%@ Page Language=\"C#\" ValidateRequest=\"false\" EnableViewStateMac='False' Inherits=\"X\" %>",
    "<%-- a comment <%= Secret %> --%>",
    "<html><body>",
    "<% if (Request[\"q\"] != null) { %>",
    "  <p><%= Request[\"q\"] %></p>",
    "  <p><%: Model.Name %></p>",
    "<% } %>",
    "<asp:Repeater runat=\"server\"><ItemTemplate><%# Eval(\"Name\") %></ItemTemplate></asp:Repeater>",
    "<script runat=\"server\">",
    "  protected void Page_Load(object sender, EventArgs e) { var a = 1; }",
    "</script>",
    "<script>var v = '<%= Model.V %>';</script>",
    "</body></html>",
    "",
  ].join("\n");

  it("keeps line identity and emits valid C#", async () => {
    const vv = aspxToVirtual(page);
    expect(vv.problems).toEqual([]);
    expectLineIdentity(page, vv.code);
    await expectValidCsharp(vv.code);
  });

  it("turns each code form into its statement", () => {
    const { code } = aspxToVirtual(page);
    expect(code).toContain("if (Request[\"q\"] != null) {");
    expect(code).toContain("Response.Write(Request[\"q\"]);");
    expect(code).toContain("__out(Model.Name);");
    expect(code).toContain("__bind(Eval(\"Name\"));");
    expect(code).toContain("protected void Page_Load(object sender, EventArgs e) { var a = 1; }");
    expect(code).not.toContain("Secret");
  });

  it("records output spans with kind and markup context", () => {
    const spans = aspxToVirtual(page).spans.filter((s) => s.kind !== "directive" && s.kind !== "block");
    expect(spans.map((s) => [s.kind, s.text, s.line, s.context])).toEqual([
      ["raw", "Request[\"q\"]", 5, "html"],
      ["encoded", "Model.Name", 6, "html"],
      ["bind", "Eval(\"Name\")", 8, "html"],
      ["raw", "Model.V", 12, "script"],
    ]);
  });

  it("records an encoded nugget of an already-HTML value as raw (views depth)", () => {
    const spans = aspxToVirtual("<p><%: new HtmlString(x) %></p><p><%: MvcHtmlString.Create(y) %></p><p><%: z %></p>\n").spans;
    expect(spans.map((s) => s.kind)).toEqual(["raw", "raw", "encoded"]);
  });

  it("hands inline script blocks to JavaScript with outputs as a placeholder (views depth)", () => {
    const page = "<p><%= a %></p>\n<script>\n  var q = '<%= Request[\"q\"] %>';<% if (x) { %>\n  eval(q);<% } %>\n</script>\n";
    const vv = aspxToVirtual(page);
    const js = vv.embedded![0]!.code.split("\n");
    expect(vv.embedded![0]!.lang).toBe("javascript");
    expect(js.length).toBe(page.split("\n").length);
    expect(js[0]!.trim()).toBe("");
    // Padded to the output's length so later columns keep their view positions (review M7).
    expect(js[2]!.trim()).toMatch(/^var q = '__razor_out {8}';$/);
    expect(js[3]!.trim()).toBe("eval(q);");
    expect(aspxToVirtual("<script runat=\"server\">void F() {}</script>\n").embedded).toBeUndefined();
  });

  it("marks data-binding spans encoded or not", () => {
    const binds = aspxToVirtual("<%# Eval(\"A\") %><%#: Eval(\"B\") %>\n").spans;
    expect(binds.map((s) => [s.kind, s.data?.encoded])).toEqual([["bind", false], ["bind", true]]);
  });

  it("parses directive attributes case-insensitively", () => {
    const d = aspxToVirtual(page).spans.find((s) => s.kind === "directive")!;
    expect(d).toMatchObject({ line: 1, data: { name: "page", attrs: { validaterequest: "false", enableviewstatemac: "False", language: "C#" } } });
    const c = aspxToVirtual("<%@ Control EnableEventValidation=false %>\n").spans[0]!;
    expect(c.data).toMatchObject({ name: "control", attrs: { enableeventvalidation: "false" } });
  });

  it("records forms: a Web Forms server form, a plain post form, an MVC BeginForm with and without a token", () => {
    const server = aspxToVirtual("<form id=\"f\" runat=\"server\">\n</form>\n").spans.find((s) => s.kind === "form")!;
    expect(server.data).toMatchObject({ webForms: true });
    const plain = aspxToVirtual("<form method=\"post\" action=\"/x\">\n</form>\n").spans.find((s) => s.kind === "form")!;
    expect(plain.data).toMatchObject({ method: "post", hasToken: false, webForms: false });
    const withToken = aspxToVirtual("<% using (Html.BeginForm()) { %>\n<%= Html.AntiForgeryToken() %>\n<% } %>\n").spans.find((s) => s.kind === "form")!;
    expect(withToken).toMatchObject({ line: 1, data: { method: "post", hasToken: true } });
    const noToken = aspxToVirtual("<% using (Html.BeginForm()) { %>\n<input />\n<% } %>\n<p><%: Html.AntiForgeryToken() %></p>\n").spans.find((s) => s.kind === "form")!;
    expect(noToken.data).toMatchObject({ hasToken: false });
  });

  it("adds the statement terminator a <% %> statement leaves out", async () => {
    const vv = aspxToVirtual("<% Html.AntiForgeryToken() %>\n");
    expect(vv.code).toContain("Html.AntiForgeryToken();");
    await expectValidCsharp(vv.code);
  });

  it("reports an unclosed <% and unbalanced braces", () => {
    expect(aspxToVirtual("<p><%= x </p>\n").problems.length).toBeGreaterThan(0);
    expect(aspxToVirtual("<% if (a) { %>\n<p>x</p>\n").problems[0]).toMatch(/line 1/);
  });
});
