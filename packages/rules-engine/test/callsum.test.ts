import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ParserPool } from "@scanx-sec/parser";
import {
  RuleEngine, applyCallConditions, linkAcrossFiles, type EngineOptions, type FileFacts, type Rule,
} from "@scanx-sec/rules-engine";

const pool = new ParserPool();

const sqlRule = (extra: Partial<NonNullable<Rule["taint"]>> = {}): Rule => ({
  id: "t.sql-injection", severity: "critical", languages: ["java"], message: "m",
  taint: {
    sources: [{ pattern: "request.getParameter($X)" }],
    sinks: [{ pattern: "$S.execute($DATA)" }],
    guards: ["allowlist"],
    ...extra,
  },
});

/** The whole SAST pipeline over in-memory java files: per-file findings, conditions, linking. */
async function scan(files: Record<string, string>, rules: Rule[], options: EngineOptions = {}): Promise<string[]> {
  const eng = new RuleEngine(pool, options);
  const facts: FileFacts[] = [];
  const findings = [];
  for (const [file, src] of Object.entries(files)) {
    const r = await eng.analyzeFile(rules, new Map(), file, "java", src, () => {});
    findings.push(...r.findings);
    facts.push(r.facts);
  }
  const linked = linkAcrossFiles(rules, facts, () => {});
  return [...applyCallConditions(findings, facts), ...linked]
    .map((f) => `${f.file}:${f.startLine}`)
    .sort();
}

/** Lines of `src` holding `// flag` — what a single-file scan must report. */
const flagged = (file: string, src: string): string[] =>
  src.split("\n").flatMap((l, i) => (l.includes("// flag") ? [`${file}:${i + 1}`] : [])).sort();

describe("return summaries (FP tuning R4a)", () => {
  const SRC = [
    "class S {",
    "  void h(HttpServletRequest request, Statement stmt) {",
    "    String f = request.getParameter(\"f\");",
    "    List<Object> args = new ArrayList<>();",
    "    StringBuilder w = where(f, args);",
    "    stmt.execute(\"SELECT 1\" + w);",
    "    stmt.execute(\"SELECT 1\" + positionBase(f, args));",
    "    stmt.execute(\"SELECT 1\" + buildWhere(f)); // flag",
    "    stmt.execute(\"SELECT 1\" + appendName(f)); // flag",
    "    stmt.execute(\"SELECT 1\" + this.fieldBuffer(f)); // flag",
    "    stmt.execute(\"SELECT 1\" + make(f).v); // flag",
    "    stmt.execute(\"SELECT 1\" + mapped(java.util.List.of(f))); // flag",
    "    stmt.execute(\"SELECT 1\" + helper.render(f)); // flag",
    "    stmt.execute(\"SELECT 1\" + where(f, args) + f); // flag",
    "  }",
    "  private StringBuilder where(String f, List<Object> args) {",
    "    StringBuilder w = new StringBuilder();",
    "    if (f != null && !f.isBlank()) { w.append(\" AND x = ?\"); args.add(f.trim()); }",
    "    String like = \"%\" + f + \"%\";",
    "    args.add(like);",
    "    return w;",
    "  }",
    "  private String positionBase(String f, List<Object> args) {",
    "    StringBuilder where = new StringBuilder(\" WHERE a = ?\");",
    "    args.add(f);",
    "    return \" FROM t\" + where;",
    "  }",
    "  private String buildWhere(String name) { return \" WHERE n = '\" + name + \"'\"; }",
    "  private String appendName(String name) {",
    "    StringBuilder sb = new StringBuilder(\" WHERE n = '\");",
    "    sb.append(name).append(\"'\");",
    "    return sb.toString();",
    "  }",
    "  private final StringBuilder buf = new StringBuilder();",
    "  private String fieldBuffer(String name) { this.buf.append(name); return this.buf.toString(); }",
    "  private static Holder make(String r) { Holder h = new Holder(); h.v = r; return h; }",
    "  private static String mapped(java.util.List<String> xs) {",
    "    StringBuilder sb = new StringBuilder();",
    "    xs.forEach(x -> sb.append(x));",
    "    return sb.toString();",
    "  }",
    "}",
  ].join("\n");
  it("a helper whose returned value does not depend on the tainted argument is clean; one that returns it is not", async () => {
    expect(await scan({ "S.java": SRC }, [sqlRule()])).toEqual(flagged("S.java", SRC));
  });

  const CATALOG = [
    "class Catalog {",
    "  static String activePredicate(String table, String status) {",
    "    return \"ACTIVE\".equals(status) ? \" AND is_active\" : \"\";",
    "  }",
    "  static String echo(String s) { return \" AND n = '\" + s + \"'\"; }",
    "  private static final java.util.Map<String, String> SPECS = java.util.Map.of(\"a\", \"t_a\");",
    "  String tableFor(String slug) {",
    "    String spec = SPECS.get(slug);",
    "    return spec == null ? null : spec;",
    "  }",
    "}",
  ].join("\n");
  const CALLER = [
    "class C {",
    "  private final Catalog catalog;",
    "  void h(HttpServletRequest request, Statement stmt) {",
    "    String s = request.getParameter(\"s\");",
    "    stmt.execute(\"SELECT 1\" + Catalog.activePredicate(\"t\", s));",
    "    stmt.execute(\"SELECT 1 FROM \" + catalog.tableFor(s));",
    "    stmt.execute(\"SELECT 1\" + Catalog.echo(s)); // flag",
    "    stmt.execute(\"SELECT 1\" + other.activePredicate(\"t\", s)); // flag",
    "  }",
    "}",
  ].join("\n");
  it("resolves across files through the receiver's declared type; an unknown receiver keeps the finding", async () => {
    expect(await scan({ "C.java": CALLER, "Catalog.java": CATALOG }, [sqlRule()])).toEqual(flagged("C.java", CALLER));
  });
  it("an assignment under a branch, a switch or a loop adds to what a name holds, never replaces it", async () => {
    const src = [
      "class W {",
      "  void h(HttpServletRequest request, Statement stmt) {",
      "    String p = request.getParameter(\"p\");",
      "    stmt.execute(\"SELECT \" + pick(p)); // flag",
      "    stmt.execute(\"SELECT \" + guarded(p, true)); // flag",
      "    stmt.execute(\"SELECT \" + looped(p)); // flag",
      "    stmt.execute(\"SELECT \" + overwritten(p));",
      "  }",
      "  private static String pick(String param) {",
      "    String bar;",
      "    switch (\"ABC\".charAt(1)) {",
      "      case 'A': bar = param; break;",
      "      default: bar = \"bob\"; break;",
      "    }",
      "    return bar;",
      "  }",
      "  private static String guarded(String param, boolean f) {",
      "    String bar = param;",
      "    if (f) bar = \"safe\";",
      "    return bar;",
      "  }",
      "  private static String looped(String param) {",
      "    String bar = \"\";",
      "    for (int i = 0; i < 2; i++) { bar = param; }",
      "    return bar;",
      "  }",
      "  private static String overwritten(String param) {",
      "    String bar = param;",
      "    bar = \"constant\";",
      "    return bar;",
      "  }",
      "}",
    ].join("\n");
    expect(await scan({ "W.java": src }, [sqlRule()])).toEqual(flagged("W.java", src));
  });
  it("a local helper that returns another file's result composes with that file's summary", async () => {
    const ctl = [
      "class Ctl {",
      "  void act(HttpServletRequest request, Statement stmt) {",
      "    String register = request.getParameter(\"r\");",
      "    stmt.execute(\"UPDATE \" + resolve(register).table());",
      "    stmt.execute(\"UPDATE \" + echo(register)); // flag",
      "  }",
      "  private static Register resolve(String register) {",
      "    return Register.fromPath(register).orElseThrow(() -> new NotFound(\"no \" + register));",
      "  }",
      "  private static String echo(String r) {",
      "    String w = Register.wrap(r);",
      "    return w;",
      "  }",
      "}",
    ].join("\n");
    const reg = [
      "enum Register {",
      "  A;",
      "  static java.util.Optional<Register> fromPath(String s) {",
      "    String t = s.trim();",
      "    return java.util.Arrays.stream(values()).filter(r -> r.path.equals(t)).findFirst();",
      "  }",
      "  static String wrap(String s) { return \"'\" + s + \"'\"; }",
      "  String table() { return \"t\"; }",
      "}",
    ].join("\n");
    expect(await scan({ "Ctl.java": ctl, "Register.java": reg }, [sqlRule()])).toEqual(flagged("Ctl.java", ctl));
    expect(await scan({ "Ctl.java": ctl }, [sqlRule()])).toEqual(["Ctl.java:4", "Ctl.java:5"]);
  });
  it("without the callee's file every call stays conservative", async () => {
    expect(await scan({ "C.java": CALLER }, [sqlRule()])).toEqual(["C.java:5", "C.java:6", "C.java:7", "C.java:8"]);
  });
});

describe("guards (FP tuning R5)", () => {
  const SRC = [
    "class G {",
    "  private static final java.util.Set<String> TABLES = java.util.Set.of(\"a\", \"b\");",
    "  void ok(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    validate(t);",
    "    stmt.execute(\"SELECT * FROM \" + t);",
    "  }",
    "  void delegated(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    validateTable(t);",
    "    stmt.execute(\"SELECT * FROM \" + t);",
    "  }",
    "  void inline(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    if (!TABLES.contains(t)) { return; }",
    "    stmt.execute(\"SELECT * FROM \" + t);",
    "  }",
    "  void factory(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    if (!java.util.Set.of(\"x\", \"y\").contains(t)) throw new IllegalArgumentException();",
    "    stmt.execute(\"SELECT * FROM \" + t);",
    "  }",
    "  void notBlank(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    validateNotBlank(t);",
    "    stmt.execute(\"SELECT * FROM \" + t); // flag",
    "  }",
    "  void denyList(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    if (TABLES.contains(t)) throw new IllegalArgumentException();",
    "    stmt.execute(\"SELECT * FROM \" + t); // flag",
    "  }",
    "  void conditional(HttpServletRequest request, Statement stmt, boolean strict) {",
    "    String t = request.getParameter(\"t\");",
    "    if (strict) validate(t);",
    "    stmt.execute(\"SELECT * FROM \" + t); // flag",
    "  }",
    "  void innerBlock(HttpServletRequest request, Statement stmt, boolean strict) {",
    "    String t = request.getParameter(\"t\");",
    "    if (strict) { validate(t); stmt.execute(\"SELECT * FROM \" + t); }",
    "    stmt.execute(\"SELECT * FROM \" + t); // flag",
    "  }",
    "  void reassigned(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    validate(t);",
    "    t = request.getParameter(\"u\");",
    "    stmt.execute(\"SELECT * FROM \" + t); // flag",
    "  }",
    "  void either(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    String u = request.getParameter(\"u\");",
    "    if (!TABLES.contains(t) && !TABLES.contains(u)) throw new IllegalArgumentException();",
    "    stmt.execute(\"SELECT * FROM \" + t); // flag",
    "  }",
    "  void enumParsed(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    parseKind(t);",
    "    stmt.execute(\"SELECT * FROM \" + t);",
    "  }",
    "  private static void validate(String t) {",
    "    if (!TABLES.contains(t)) {",
    "      throw new IllegalArgumentException(\"Unknown table: \" + t);",
    "    }",
    "  }",
    "  private void validateTable(String table) { validate(table); }",
    "  private static void validateNotBlank(String t) {",
    "    if (t == null || t.isBlank()) throw new IllegalArgumentException();",
    "  }",
    "  private static void parseKind(String t) { Kind.valueOf(t); }",
    "  enum Kind { A, B }",
    "}",
  ].join("\n");
  it("an allow-list guard clears the name for the rest of its block; name-only, deny-list, conditional and partial checks do not", async () => {
    expect(await scan({ "G.java": SRC }, [sqlRule()])).toEqual(flagged("G.java", SRC));
  });
  it("a closed literal pattern is an allow-list check; an open one is not", async () => {
    const src = [
      "class P {",
      "  void closed(HttpServletRequest request, Statement stmt) {",
      "    String t = request.getParameter(\"t\");",
      "    if (!t.matches(\"[a-z_]{1,30}\")) throw new IllegalArgumentException();",
      "    stmt.execute(\"SELECT * FROM \" + t);",
      "  }",
      "  void open(HttpServletRequest request, Statement stmt) {",
      "    String t = request.getParameter(\"t\");",
      "    if (!t.matches(\"[a-z_]+.*\")) throw new IllegalArgumentException();",
      "    stmt.execute(\"SELECT * FROM \" + t); // flag",
      "  }",
      "  void negated(HttpServletRequest request, Statement stmt) {",
      "    String t = request.getParameter(\"t\");",
      "    if (!t.matches(\"[^;]+\")) throw new IllegalArgumentException();",
      "    stmt.execute(\"SELECT * FROM \" + t); // flag",
      "  }",
      "}",
    ].join("\n");
    expect(await scan({ "P.java": src }, [sqlRule({ guards: ["allowlist", "pattern"] })])).toEqual(flagged("P.java", src));
    // A rule that does not accept pattern checks keeps every finding.
    expect(await scan({ "P.java": src }, [sqlRule()])).toEqual(["P.java:10", "P.java:15", "P.java:5"]);
  });
  it("a rule that accepts no guard kind keeps every finding", async () => {
    const all = await scan({ "G.java": SRC }, [sqlRule({ guards: [] })]);
    expect(all.length).toBeGreaterThan(flagged("G.java", SRC).length);
  });

  const CATALOG = [
    "class Catalog {",
    "  private static final java.util.Set<String> ALLOWED_TABLES = java.util.Set.of(\"a\");",
    "  public static void validateTable(String table) {",
    "    if (!ALLOWED_TABLES.contains(table)) {",
    "      throw new IllegalArgumentException(\"Unknown table: \" + table);",
    "    }",
    "  }",
    "  public static void requireText(String table) {",
    "    if (table.isEmpty()) throw new IllegalArgumentException();",
    "  }",
    "}",
  ].join("\n");
  const CONTROLLER = [
    "class Ctl {",
    "  private void validateTable(String table) { Catalog.validateTable(table); }",
    "  void list(HttpServletRequest request, Statement stmt) {",
    "    String table = request.getParameter(\"t\");",
    "    validateTable(table);",
    "    stmt.execute(\"SELECT * FROM hr.\" + table);",
    "  }",
    "  void direct(HttpServletRequest request, Statement stmt) {",
    "    String table = request.getParameter(\"t\");",
    "    Catalog.validateTable(table);",
    "    stmt.execute(\"SELECT * FROM hr.\" + table);",
    "  }",
    "  void weak(HttpServletRequest request, Statement stmt) {",
    "    String table = request.getParameter(\"t\");",
    "    Catalog.requireText(table);",
    "    stmt.execute(\"SELECT * FROM hr.\" + table); // flag",
    "  }",
    "}",
  ].join("\n");
  it("a guard of another file — called directly or through a local delegate — clears the name", async () => {
    expect(await scan({ "Ctl.java": CONTROLLER, "Catalog.java": CATALOG }, [sqlRule()])).toEqual(flagged("Ctl.java", CONTROLLER));
  });
  it("without the guard's file the findings stay", async () => {
    expect(await scan({ "Ctl.java": CONTROLLER }, [sqlRule()])).toEqual(["Ctl.java:11", "Ctl.java:16", "Ctl.java:6"]);
  });
  it("a guard named by configuration (sast.taintGuards.<category>) clears the name", async () => {
    const src = CONTROLLER.replace("Catalog.requireText(table);", "Catalog.vet(table);").replace(" // flag", "");
    expect(await scan({ "Ctl.java": src, "Catalog.java": CATALOG }, [sqlRule()], { taintGuards: { "sql-injection": ["vet"] } })).toEqual([]);
  });
});

describe("helpers that return only what they checked", () => {
  const HELPERS = [
    "class Clean {",
    "  private static final java.util.Set<String> COLS = java.util.Set.of(\"name\", \"created_at\");",
    "  private static final java.util.Map<String, String> INTERVALS = java.util.Map.of(\"1h\", \"1 hour\");",
    "  private String late = \"\";",
    "  static String column(String col) {",
    "    if (COLS.contains(col)) return col;",
    "    return \"name\";",
    "  }",
    "  static String columnOrDefault(String col) {",
    "    if (!COLS.contains(col)) return \"name\";",
    "    return col;",
    "  }",
    "  static String ident(String raw) {",
    "    String key = raw.trim().toLowerCase();",
    "    if (key.matches(\"[a-z_]{1,30}\")) return key;",
    "    return \"id\";",
    "  }",
    "  static String interval(String raw) {",
    "    String key = raw.trim().toLowerCase();",
    "    String safe = INTERVALS.get(key);",
    "    if (safe != null) return safe;",
    "    if (key.matches(\"^\\\\d{1,4}\\\\s*(hours?|days?|minutes?)$\")) return key;",
    "    return \"24 hours\";",
    "  }",
    "  static String anything(String raw) {",
    "    if (raw.matches(\".*name.*\")) return raw;",
    "    return \"name\";",
    "  }",
    "  static String words(String raw) {",
    "    if (raw.matches(\"[a-z\\\\s]+\")) return raw;",
    "    return \"name\";",
    "  }",
    "  static String changed(String col, String extra) {",
    "    if (COLS.contains(col)) { col = col + extra; return col; }",
    "    return \"name\";",
    "  }",
    "  static String other(String col, String extra) {",
    "    if (COLS.contains(col)) return extra;",
    "    return \"name\";",
    "  }",
    "  static String either(String col) {",
    "    if (col.isEmpty() || COLS.contains(col)) return col;",
    "    return \"name\";",
    "  }",
    "}",
  ].join("\n");
  const call = (name: string, flag: boolean, args = "t") => [
    "  void " + name + "(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    stmt.execute(\"SELECT * FROM x ORDER BY \" + Clean." + name + "(" + args + "));" + (flag ? " // flag" : ""),
    "  }",
  ];
  const CALLER = [
    "class Ctl {",
    ...call("column", false), ...call("columnOrDefault", false), ...call("ident", false), ...call("interval", false),
    ...call("anything", true), ...call("words", true), ...call("changed", true, "t, t"), ...call("other", true, "\"name\", t"), ...call("either", true),
    "  void statement(HttpServletRequest request, Statement stmt) {",
    "    String t = request.getParameter(\"t\");",
    "    Clean.column(t);",
    "    stmt.execute(\"SELECT * FROM x ORDER BY \" + t); // flag",
    "  }",
    "}",
  ].join("\n");
  const both = sqlRule({ guards: ["allowlist", "pattern"] });

  it("a value returned under its own allow-list or closed-pattern check is clean; any other return is not", async () => {
    expect(await scan({ "Ctl.java": CALLER, "Clean.java": HELPERS }, [both])).toEqual(flagged("Ctl.java", CALLER));
  });
  it("the same holds for helpers of the calling class", async () => {
    const src = (HELPERS.replace(/\n}$/, "\n") + CALLER.replace("class Ctl {\n", "")).replace(/Clean\.(\w+)\(/g, "$1(");
    expect(await scan({ "Clean.java": src }, [both])).toEqual(flagged("Clean.java", src));
  });
  it("a rule clears only the kinds of check it accepts", async () => {
    const lines = CALLER.split("\n");
    const line = (name: string) => "Ctl.java:" + (lines.findIndex((l) => l.includes("Clean." + name + "(")) + 1);
    const allowOnly = await scan({ "Ctl.java": CALLER, "Clean.java": HELPERS }, [sqlRule()]);
    expect(allowOnly).toEqual([...flagged("Ctl.java", CALLER), line("ident"), line("interval")].sort());
    const none = await scan({ "Ctl.java": CALLER, "Clean.java": HELPERS }, [sqlRule({ guards: [] })]);
    expect(none).toEqual([...flagged("Ctl.java", CALLER), line("ident"), line("interval"), line("column"), line("columnOrDefault")].sort());
  });
  it("without the helper's file every call stays conservative", async () => {
    expect((await scan({ "Ctl.java": CALLER }, [both])).length).toBe(10);
  });
});

describe("egress guards (FP tuning G1)", () => {
  const ssrf: Rule = {
    id: "t.ssrf", severity: "high", languages: ["java"], message: "m",
    taint: { sources: [{ pattern: "request.getParameter($X)" }], sinks: [{ pattern: "$B.uri($DATA)" }], guards: ["allowlist", "egress"] },
  };
  const GUARD = [
    "class HostGuard {",
    "  public void requireSafeTarget(String url, String context) {",
    "    resolveSafe(url, context);",
    "  }",
    "  public java.util.List<InetAddress> resolveSafe(String url, String context) {",
    "    URI uri = URI.create(url);",
    "    java.util.List<String> violations = syntacticViolations(uri);",
    "    if (!violations.isEmpty()) {",
    "      throw new IllegalStateException(context);",
    "    }",
    "    return java.util.List.of();",
    "  }",
    "  private java.util.List<String> syntacticViolations(URI uri) {",
    "    java.util.List<String> out = new java.util.ArrayList<>();",
    "    InetAddress a = InetAddress.getByName(uri.getHost());",
    "    if (classify(a) != null) out.add(\"private\");",
    "    return out;",
    "  }",
    "  private static String classify(InetAddress address) {",
    "    if (address.isLoopbackAddress()) return \"a loopback address\";",
    "    if (address.isSiteLocalAddress()) return \"a private address\";",
    "    return null;",
    "  }",
    "  public URI resolveTarget(String url) {",
    "    requireSafeTarget(url, \"resolve\");",
    "    return URI.create(url);",
    "  }",
    "  public void requireHttps(String url) {",
    "    if (!url.startsWith(\"https://\")) throw new IllegalStateException();",
    "  }",
    "}",
  ].join("\n");
  const CLIENT = [
    "class Client {",
    "  private final HostGuard guard;",
    "  private final RestClient http;",
    "  void proxy(HttpServletRequest request) {",
    "    String url = request.getParameter(\"u\");",
    "    try {",
    "      guard.requireSafeTarget(url, \"proxy\");",
    "    } catch (IllegalStateException refused) {",
    "      throw new RuntimeException(refused);",
    "    }",
    "    http.get().uri(url).retrieve();",
    "  }",
    "  void renew(HttpServletRequest request, Auth auth) {",
    "    guard.requireSafeTarget(auth.loginUrl(request.getParameter(\"u\")), \"renew\");",
    "    http.post().uri(auth.loginUrl(request.getParameter(\"u\"))).retrieve();",
    "  }",
    "  void swallowed(HttpServletRequest request) {",
    "    String url = request.getParameter(\"u\");",
    "    try { guard.requireSafeTarget(url, \"x\"); } catch (IllegalStateException e) { log(e); }",
    "    http.get().uri(url).retrieve(); // flag",
    "  }",
    "  void httpsOnly(HttpServletRequest request) {",
    "    String url = request.getParameter(\"u\");",
    "    guard.requireHttps(url);",
    "    http.get().uri(url).retrieve(); // flag",
    "  }",
    "  void memberGuarded(HttpServletRequest request, Auth auth) {",
    "    Auth a = auth.from(request.getParameter(\"u\"));",
    "    guard.requireSafeTarget(a.loginUrl(), \"renew\");",
    "    http.post().uri(a.loginUrl()).retrieve();",
    "    http.post().uri(a.otherUrl()).retrieve(); // flag",
    "  }",
    "  void returned(HttpServletRequest request) {",
    "    URI target = guard.resolveTarget(request.getParameter(\"u\"));",
    "    http.get().uri(target).retrieve();",
    "    http.get().uri(URI.create(request.getParameter(\"u\"))).retrieve(); // flag",
    "  }",
    "}",
  ].join("\n");
  it("a guard that vets the target by a private-address check and throws clears it, across files and a rethrowing try", async () => {
    expect(await scan({ "Client.java": CLIENT, "HostGuard.java": GUARD }, [ssrf])).toEqual(flagged("Client.java", CLIENT));
  });
  it("a guard delegating a value derived from its parameter, inside a rethrowing try, is an egress guard only", async () => {
    const wrapper = [
      "class UrlGuard {",
      "  private final HostGuard hostGuard;",
      "  public URI requireFetchable(String url) {",
      "    URI uri = URI.create(url.trim());",
      "    try {",
      "      hostGuard.requireSafeTarget(probe(uri), \"fetch\");",
      "    } catch (IllegalStateException refused) {",
      "      throw new IllegalArgumentException(refused);",
      "    }",
      "    return uri;",
      "  }",
      "  private static String probe(URI uri) { return \"https://\" + uri.getHost(); }",
      "}",
    ].join("\n");
    const fetcher = [
      "class Fetcher {",
      "  private final UrlGuard guard;",
      "  private final HttpClient http;",
      "  void fetch(HttpServletRequest request) {",
      "    URI target = guard.requireFetchable(request.getParameter(\"u\"));",
      "    http.get().uri(target).retrieve();",
      "  }",
      "}",
    ].join("\n");
    expect(await scan({ "Fetcher.java": fetcher, "UrlGuard.java": wrapper, "HostGuard.java": GUARD }, [ssrf])).toEqual([]);
    const allowOnly = { ...ssrf, taint: { ...ssrf.taint!, guards: ["allowlist" as const] } };
    expect(await scan({ "Fetcher.java": fetcher, "UrlGuard.java": wrapper, "HostGuard.java": GUARD }, [allowOnly])).toEqual(["Fetcher.java:6"]);
  });
  it("a same-arity overload is chosen by the argument's declared type", async () => {
    const guard = [
      "class CbGuard {",
      "  public void requireSafeTarget(String url, String ctx) {",
      "    URI uri = URI.create(url);",
      "    java.util.List<String> syntactic = syntacticViolations(uri);",
      "    if (!syntactic.isEmpty()) throw new IllegalStateException(ctx);",
      "  }",
      "  public java.util.List<String> syntacticViolations(String url) { return java.util.List.of(); }",
      "  private java.util.List<String> syntacticViolations(URI uri) {",
      "    java.util.List<String> out = new java.util.ArrayList<>();",
      "    InetAddress a = InetAddress.getByName(uri.getHost());",
      "    if (a.isSiteLocalAddress()) out.add(\"private\");",
      "    return out;",
      "  }",
      "}",
    ].join("\n");
    const client = [
      "class Hook {",
      "  private final CbGuard hostGuard;",
      "  private final RestClient http;",
      "  void send(HttpServletRequest request) {",
      "    String url = request.getParameter(\"u\");",
      "    hostGuard.requireSafeTarget(url, \"hook\");",
      "    http.post().uri(url).retrieve();",
      "  }",
      "}",
    ].join("\n");
    expect(await scan({ "Hook.java": client, "CbGuard.java": guard }, [ssrf])).toEqual([]);
  });
  it("the egress kind only clears a rule that accepts it", async () => {
    const sqlOnly = { ...ssrf, taint: { ...ssrf.taint!, guards: ["allowlist" as const] } };
    const lines = await scan({ "Client.java": CLIENT, "HostGuard.java": GUARD }, [sqlOnly]);
    expect(lines).toContain("Client.java:11");
  });
});

describe("lookups (FP tuning R4)", () => {
  const SRC = [
    "class R {",
    "  void h(HttpServletRequest request, Statement stmt, ReportRepo repo, JdbcTemplate jdbc) {",
    "    String code = request.getParameter(\"c\");",
    "    ReportDefinition def = repo.findByReportCode(code).orElseThrow();",
    "    stmt.execute(def.queryTemplate()); // stored",
    "    java.util.List<String> cols = jdbc.queryForList(\"SELECT c FROM cols WHERE t = ?\", String.class, code);",
    "    stmt.execute(\"SELECT \" + String.join(\",\", cols) + \" FROM t\"); // stored",
    "    stmt.execute(\"SELECT 1 WHERE c = '\" + code + \"'\"); // flag",
    "    stmt.execute(\"SELECT \" + cache.lookup(code)); // flag",
    "  }",
    "}",
  ].join("\n");
  it("a lookup's result is not the request's text for a lookups: clean rule", async () => {
    expect(await scan({ "R.java": SRC }, [sqlRule({ lookups: "clean" })])).toEqual(flagged("R.java", SRC));
  });
  it("without lookups: clean the lookup result stays tainted", async () => {
    expect((await scan({ "R.java": SRC }, [sqlRule()])).length).toBe(4);
  });
  it("a lookups: source rule reports stored data reaching SQL (second order)", async () => {
    const stored: Rule = {
      id: "t.sql-injection-stored", severity: "medium", languages: ["java"], message: "m",
      taint: { sources: [{ pattern: "rs.getString(...)" }], sinks: [{ pattern: "$S.execute($DATA)" }], lookups: "source" },
    };
    const lines = SRC.split("\n").flatMap((l, i) => (l.includes("// stored") ? [`R.java:${i + 1}`] : []));
    expect(await scan({ "R.java": SRC }, [stored])).toEqual(lines);
  });
  it("sast.lookupCalls replaces the executor's lookup names", async () => {
    const out = await scan({ "R.java": SRC }, [sqlRule({ lookups: "clean" })], { lookupCalls: /^lookup$/ });
    expect(out).toEqual(["R.java:5", "R.java:7", "R.java:8"]);
  });
});

describe("enum-typed request parameters (FP tuning)", () => {
  const annotated: Rule = {
    id: "t.sql-injection", severity: "critical", languages: ["java"], message: "m",
    taint: { sources: [], paramAnnotations: ["PathVariable"], sinks: [{ pattern: "$S.execute($DATA)" }] },
  };
  const CTL = [
    "class Ctl {",
    "  private final Handler handler;",
    "  void act(@PathVariable Register register, @PathVariable String name, Statement stmt) {",
    "    handler.activate(register, stmt);",
    "    stmt.execute(\"UPDATE \" + register.table() + \" SET name = '\" + name + \"'\"); // flag",
    "  }",
    "}",
  ].join("\n");
  const HANDLER = "class Handler {\n  void activate(Register reg, Statement stmt) {\n    stmt.execute(\"UPDATE \" + reg.table() + \" SET a = 1\");\n  }\n}\n";
  it("a parameter whose type the project declares as an enum carries no payload; text beside it still does", async () => {
    const asEnum = "enum Register { A; String table() { return \"t\"; } }\n";
    expect(await scan({ "Ctl.java": CTL, "Handler.java": HANDLER, "Register.java": asEnum }, [annotated])).toEqual(flagged("Ctl.java", CTL));
  });
  it("a callee parameter declared as a project enum holds a constant, whatever the caller passes", async () => {
    const ctl = "class Ctl {\n  private final Writer writer;\n  void act(@PathVariable String name, Statement stmt) {\n    writer.write(Register.valueOf(name), stmt);\n    writer.raw(name, stmt);\n  }\n}\n";
    const writer = "class Writer {\n  void write(Register reg, Statement stmt) {\n    stmt.execute(\"INSERT INTO \" + reg.table());\n  }\n  void raw(String reg, Statement stmt) {\n    stmt.execute(\"INSERT INTO \" + reg);\n  }\n}\n";
    const asEnum = "enum Register { A; String table() { return \"t\"; } }\n";
    expect(await scan({ "Ctl.java": ctl, "Writer.java": writer, "Register.java": asEnum }, [annotated])).toEqual(["Writer.java:6"]);
    const asClass = "class Register { String table() { return t; } }\n";
    expect(await scan({ "Ctl.java": ctl, "Writer.java": writer, "Register.java": asClass }, [annotated])).toEqual(["Writer.java:3", "Writer.java:6"]);
  });
  it("a parameter whose type is a class keeps every finding", async () => {
    const asClass = "class Register { String table() { return t; } }\n";
    expect(await scan({ "Ctl.java": CTL, "Handler.java": HANDLER, "Register.java": asClass }, [annotated])).toEqual(["Ctl.java:5", "Handler.java:3"]);
  });
});

describe("engine invariant", () => {
  it("does not inline grammar node-type literals in callsum.ts / callcond.ts", () => {
    for (const f of ["../src/callsum.ts", "../src/callcond.ts"]) {
      const src = readFileSync(fileURLToPath(new URL(f, import.meta.url)), "utf8");
      expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
      for (const t of ["identifier", "block", "this", "if_statement", "return_statement"])
        expect(src).not.toContain(`"${t}"`);
      // Ruby node types (spec §9.3): mostly single words, which the snake_case
      // catch-all above cannot see, so they are listed explicitly.
      for (const t of [
        "call", "method", "block", "lambda", "binary", "unary", "subshell", "pair",
        "hash", "string", "constant", "regex", "heredoc_beginning", "element_reference",
      ]) {
        for (const q of ['"', "'", "`"])
          expect(src, `${f} must not hardcode the node type ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
  });
});
