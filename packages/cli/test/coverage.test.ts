import { describe, it, expect } from "vitest";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { COVERAGE_LANGS, loadRegistry, parityProblems, todoCount, type Family, type ItemRow, type Registry, type RuleMeta } from "../src/coverage.js";

const rule = (id: string, over: Partial<RuleMeta> = {}): RuleMeta => ({ id, severity: "high", cwe: "CWE-79", owasp: "A03:2021", ...over });
function family(cells: Partial<Family["languages"]>, over: Partial<Family> = {}): Family {
  const languages = Object.fromEntries(COVERAGE_LANGS.map((l) => [l, cells[l] ?? { na: "not applicable" }])) as Family["languages"];
  return { family: "xss", title: "XSS", cwe: ["CWE-79"], owasp: "A03:2021", languages, ...over };
}
const reg = (...families: Family[]): Registry => ({ items: [], families });

describe("parityProblems (Plan 14)", () => {
  it("accepts a consistent registry", () => {
    expect(parityProblems(reg(family({ js: { rules: ["js.xss-response"] }, java: { rules: ["java.xss"] } })), [rule("js.xss-response"), rule("java.xss")])).toEqual([]);
  });
  it("names a shipped rule that is in no family", () => {
    expect(parityProblems(reg(family({ java: { rules: ["java.xss"] } })), [rule("java.xss"), rule("go.new-thing")])).toEqual(["go.new-thing: in no family"]);
  });
  it("names a cell id that is not shipped, or not that language's", () => {
    expect(parityProblems(reg(family({ java: { rules: ["java.xss", "kt.xss"] } })), [rule("java.xss"), rule("kt.xss")])).toContain("xss.java: kt.xss is not a java rule");
    expect(parityProblems(reg(family({ java: { rules: ["java.gone"] } })), [])).toContain("xss.java: java.gone is not shipped");
  });
  it("names a rule listed in two families", () => {
    const a = family({ java: { rules: ["java.xss"] } });
    const b = family({ java: { rules: ["java.xss"] } }, { family: "xss2" });
    expect(parityProblems(reg(a, b), [rule("java.xss")])).toContain("java.xss is in two families: xss, xss2");
  });
  it("flags a stale ledger cell once the family's rule ships in that language", () => {
    expect(parityProblems(reg(family({ java: { rules: ["java.xss"] }, go: { todo: "port" } })), [rule("java.xss"), rule("go.xss")]))
      .toContain("xss.go: go.xss is shipped — replace the ledger entry with { rules: [go.xss] }");
  });
  it("requires a reason on ledger cells", () => {
    expect(parityProblems(reg(family({ java: { rules: ["java.xss"] }, go: { na: " " } })), [rule("java.xss")])).toContain("xss.go: a ledger cell needs a reason");
  });
  it("requires family CWE and OWASP agreement", () => {
    const p = parityProblems(reg(family({ java: { rules: ["java.xss"] }, go: { rules: ["go.xss"] } })), [rule("java.xss"), rule("go.xss", { cwe: "CWE-80", owasp: undefined })]);
    expect(p).toContain("go.xss: cwe CWE-80 is not the family's CWE-79");
    expect(p).toContain("go.xss: owasp (none) is not the family's A03:2021");
  });
  it("limits severity spread to one level unless the family carries a severity-note", () => {
    const cells = { java: { rules: ["java.xss"] }, go: { rules: ["go.xss"] } };
    const rules = [rule("java.xss", { severity: "high" }), rule("go.xss", { severity: "low" })];
    expect(parityProblems(reg(family(cells)), rules)).toContain("xss: severities span more than one level (java.xss high, go.xss low) with no severity-note");
    expect(parityProblems(reg(family(cells, { severityNote: "why" })), rules)).toEqual([]);
  });
  it("checks item rows reference known families and shipped config rules", () => {
    const r: Registry = { families: [family({ java: { rules: ["java.xss"] } })], items: [{ items: "10", category: "XSS", disposition: "A", families: ["xss", "nope"], config: ["iac.gone"], extra: [], evidence: "", limit: "" }] };
    const p = parityProblems(r, [rule("java.xss")]);
    expect(p).toContain("item 10: unknown family nope");
    expect(p).toContain("item 10: iac.gone is not shipped");
  });
  it("rejects an empty rules cell and a cell with more than one kind (final review I4)", () => {
    expect(parityProblems(reg(family({ java: { rules: ["java.xss"] }, go: { rules: [] } })), [rule("java.xss")])).toContain("xss.go: a rules cell needs at least one rule id");
    const both = { rules: ["java.xss"], na: "x" } as unknown as Family["languages"]["java"];
    expect(parityProblems(reg(family({ java: both })), [rule("java.xss")])).toContain("xss.java: a cell is exactly one of rules / na / todo");
  });
  it("rejects a rules cell that is not a list (final review I4)", () => {
    const str = { rules: "java.xss" } as unknown as Family["languages"]["java"];
    expect(parityProblems(reg(family({ java: str })), [rule("java.xss")])).toContain("xss.java: rules must be a list of rule ids");
  });
  it("loadRegistry turns a single cwe into a list, so CWE-79 is not a substring match of CWE-798 (final review I4)", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-reg-"));
    const path = join(dir, "families.yaml");
    writeFileSync(path, [
      "families:",
      "  - family: xss",
      "    title: X",
      "    cwe: CWE-798",
      "    owasp: A03:2021",
      "    languages: { js: { rules: [js.xss] }, java: { na: a }, kt: { na: a }, py: { na: a }, go: { na: a }, php: { na: a }, cs: { na: a } }",
    ].join("\n"));
    const r = loadRegistry(path);
    expect(r.families[0]!.cwe).toEqual(["CWE-798"]);
    expect(parityProblems(r, [rule("js.xss")])).toContain("js.xss: cwe CWE-79 is not the family's CWE-798");
  });
  it("counts todo cells", () => {
    expect(todoCount(reg(family({ java: { rules: ["java.xss"] }, go: { todo: "a" }, kt: { todo: "b" } })))).toBe(2);
  });
});

import { renderCoverage } from "../src/coverage.js";

describe("renderCoverage (Plan 14)", () => {
  const f = family({
    js: { rules: ["js.xss-dom", "js.xss-response"] }, java: { rules: ["java.xss"] }, go: { todo: "port (Task 9)" }, php: { na: "n/a (browser)" },
  }, { title: "XSS (server response)" });
  const r: Registry = { families: [f], items: [{ items: "10, 52", category: "XSS", disposition: "A", families: ["xss"], config: ["iac.debug-config"], extra: ["`graphql-introspection` (not shipped)"], evidence: "govwa", limit: "l" }] };
  const out = renderCoverage(r, "A\n<!-- items -->\nB\n<!-- matrix -->\nC");
  it("renders an item row per registry item, grouping shipped ids by rule name with their languages", () => {
    expect(out).toContain("| 10, 52 | XSS | A | `xss-dom` (js)<br>`xss-response` (js)<br>`xss` (java)<br>`iac.debug-config` (config)<br>`graphql-introspection` (not shipped) | govwa | l |");
  });
  it("renders a matrix row per family: shipped, planned and n/a cells", () => {
    expect(out).toContain("| XSS (server response) | 10, 52 | ✅ `js.xss-dom` `js.xss-response` | ✅ `java.xss` | — not applicable | — not applicable | ⏳ planned: port (Task 9) | n/a (browser) | — not applicable |");
  });
  it("keeps the template text around the tables", () => {
    expect(out.startsWith("A\n")).toBe(true);
    expect(out.endsWith("\nC")).toBe(true);
  });
});

import { EXPECT_MARKER } from "../src/rules-cmd.js";
import { parseCoverMarkers, readCoverMarkers, depthProblems, depthTodoCount, type CoverMarker } from "../src/coverage.js";

describe("cover markers (depth parity)", () => {
  it("reads targets with spaces and slashes, several per line, before or after expect-finding", () => {
    const text = [
      "db.Query(q) // expect-finding: go.sql-injection  covers: database/sql",
      "x() // covers: Spring JdbcTemplate  expect-finding: java.sql-injection covers: JDBC",
      "<a/> <!-- expect-finding: php.xss covers: echo -->",
      "plain line",
    ].join("\n");
    expect(parseCoverMarkers("f", text)).toEqual([
      { file: "f", line: 1, ruleIds: ["go.sql-injection"], targets: ["database/sql"] },
      { file: "f", line: 2, ruleIds: ["java.sql-injection"], targets: ["Spring JdbcTemplate", "JDBC"] },
      { file: "f", line: 3, ruleIds: ["php.xss"], targets: ["echo"] },
    ]);
  });
  it("strips Razor and Web Forms comment closers from markers (razor views)", () => {
    const text = [
      "@Html.Raw(Model.A) @* expect-finding: cs.view-raw-output covers: Razor views *@",
      "<%= Model.A %> <%-- expect-finding: cs.view-raw-output covers: Web Forms <%= %>--%>",
      "<%= Model.B %> <%-- expect-finding: cs.view-raw-output--%>",
    ].join("\n");
    expect(parseCoverMarkers("f", text)).toEqual([
      { file: "f", line: 1, ruleIds: ["cs.view-raw-output"], targets: ["Razor views"] },
      { file: "f", line: 2, ruleIds: ["cs.view-raw-output"], targets: ["Web Forms <%= %>"] },
    ]);
    expect([...text.split("\n")[2]!.matchAll(EXPECT_MARKER)].map((m) => m[1])).toEqual(["cs.view-raw-output"]);
  });
  it("does not read discovers: / recovers: as a covers: marker (final review M2)", () => {
    expect(parseCoverMarkers("f", "x() // discovers: JDBC expect-finding: java.sql-injection")).toEqual([]);
    expect(parseCoverMarkers("f", "x() // recovers: JDBC expect-finding: java.sql-injection covers: JPA")).toEqual([
      { file: "f", line: 1, ruleIds: ["java.sql-injection"], targets: ["JPA"] },
    ]);
  });
  it("reads only the fixture files scanx rules test checks: top-level, known language (final review M1)", () => {
    const pack = mkdtempSync(join(tmpdir(), "scanx-covers-"));
    mkdirSync(join(pack, "fixtures", "nested"), { recursive: true });
    writeFileSync(join(pack, "fixtures", "a.go"), "x() // expect-finding: go.xss covers: net/http\n");
    writeFileSync(join(pack, "fixtures", "nested", "b.go"), "x() // expect-finding: go.xss covers: gin\n");
    writeFileSync(join(pack, "fixtures", "notes.txt"), "x() // expect-finding: go.xss covers: echo\n");
    expect(readCoverMarkers([pack]).flatMap((mk) => mk.targets)).toEqual(["net/http"]);
  });
});

describe("depthProblems", () => {
  const depthFamily = (depth: Family["depth"], rulesGo = ["go.xss"]): Registry => reg(family({ go: { rules: rulesGo } }, { depth }));
  const m = (ruleIds: string[], targets: string[]): CoverMarker => ({ file: "x.go", line: 1, ruleIds, targets });
  it("accepts a proved target and ledgered ones", () => {
    const r = depthFamily({ go: [{ target: "net/http" }, { target: "gin", todo: "later" }, { target: "echo", na: "no sink" }] });
    expect(depthProblems(r, [m(["go.xss"], ["net/http"])])).toEqual([]);
  });
  it("flags an unproved target, a stale ledger entry and an unknown marker target", () => {
    const r = depthFamily({ go: [{ target: "net/http" }, { target: "gin", todo: "later" }] });
    const p = depthProblems(r, [m(["go.xss"], ["gin", "fiber"])]);
    expect(p).toContain("xss.go: target net/http is not proved by any covers: marker (add one, or mark it todo / na)");
    expect(p).toContain("xss.go: target gin is proved — remove its todo / na");
    expect(p).toContain("x.go:1: covers: fiber is not a target of xss.go");
  });
  it("does not let another family's rule prove this family's target", () => {
    const xss = family({ go: { rules: ["go.xss"] } }, { depth: { go: [{ target: "net/http" }] } });
    const ssrf = family({ go: { rules: ["go.ssrf"] } }, { family: "ssrf", title: "SSRF", depth: { go: [{ target: "net/http" }] } });
    const p = depthProblems(reg(xss, ssrf), [m(["go.ssrf"], ["net/http"])]);
    expect(p).toEqual(["xss.go: target net/http is not proved by any covers: marker (add one, or mark it todo / na)"]);
  });
  it("names a rule that is in no family", () => {
    expect(depthProblems(depthFamily({ go: [{ target: "net/http" }] }), [m(["go.sql-injection"], ["net/http"])])).toContain("x.go:1: go.sql-injection is in no family");
  });
  it("flags an unknown depth language and a target with both todo and na (final review M2)", () => {
    const r = depthFamily({ go: [{ target: "net/http" }, { target: "gin", todo: "t", na: "n" }], python: [{ target: "Flask", todo: "t" }] } as Family["depth"]);
    const p = depthProblems(r, [m(["go.xss"], ["net/http"])]);
    expect(p).toContain("xss: unknown depth language python");
    expect(p).toContain("xss.go: target gin has both todo and na");
  });
  it("flags a marker without expect-finding, a shipped cell without targets, and duplicate targets", () => {
    expect(depthProblems(depthFamily({ go: [{ target: "a" }] }), [m([], ["a"])])).toContain("x.go:1: covers: without an expect-finding");
    expect(depthProblems(depthFamily(undefined), [])).toContain("xss.go: a shipped cell needs at least one depth target");
    expect(depthProblems(depthFamily({ go: [{ target: "a", todo: "t" }, { target: "a", todo: "t" }] }), [])).toContain("xss.go: duplicate target a");
  });
  it("counts todo targets", () => {
    expect(depthTodoCount(depthFamily({ go: [{ target: "a", todo: "t" }, { target: "b", todo: "t" }, { target: "c", na: "n" }] }))).toBe(2);
  });
});

describe("renderCoverage depth section", () => {
  it("lists each family's targets per language: covered plain, planned with ⏳, n/a struck", () => {
    const f = family({ go: { rules: ["go.xss"] } }, { depth: { go: [{ target: "net/http" }, { target: "gin", todo: "p1" }, { target: "echo", na: "x" }] } });
    const out = renderCoverage({ families: [f], items: [] }, "<!-- depth -->");
    expect(out).toContain("| XSS |");
    expect(out).toContain("`net/http`, ⏳ `gin`, ~~`echo`~~");
  });
  it("renders targets as code spans and escapes a pipe (final review M3)", () => {
    const f = family({ py: { rules: ["py.code-injection"] } }, { depth: { py: [{ target: "__import__" }, { target: "os.exec*" }, { target: "a | b", todo: "p1" }] } });
    expect(renderCoverage(reg(f), "<!-- depth -->")).toContain("`__import__`, `os.exec*`, ⏳ `a \\| b`");
  });
});

describe("registry robustness (Plan 14 minors)", () => {
  it("renders registry text with $ sequences literally", () => {
    const f = family({ java: { rules: ["java.xss"] } }, { title: "a $& b $$ c" });
    expect(renderCoverage(reg(f), "<!-- matrix -->")).toContain("| a $& b $$ c |");
  });
  it("does not crash on a family without a language cell or an item row without config / extra", () => {
    const f = family({ java: { rules: ["java.xss"] } });
    delete (f.languages as Partial<Family["languages"]>).go;
    const r: Registry = { families: [f], items: [{ items: "1", category: "c", disposition: "A", families: ["xss"] } as unknown as ItemRow] };
    expect(() => renderCoverage(r, "<!-- items -->\n<!-- matrix -->")).not.toThrow();
  });
  it("flags duplicate family ids and a family that no item row references", () => {
    const a = family({ java: { rules: ["java.xss"] } });
    expect(parityProblems({ families: [a, { ...a }], items: [] }, [rule("java.xss")])).toContain("duplicate family id xss");
    const other: ItemRow = { items: "9", category: "c", disposition: "A", families: [], config: [], extra: [], evidence: "", limit: "" };
    expect(parityProblems({ families: [a], items: [other] }, [rule("java.xss")])).toContain("xss: referenced by no item row");
  });
});
