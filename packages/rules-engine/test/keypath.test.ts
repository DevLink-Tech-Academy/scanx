import { describe, it, expect } from "vitest";
import { ParserPool } from "@scanx-sec/parser";
import { RuleEngine, parseRuleFile, getLanguageSupport, type Rule } from "@scanx-sec/rules-engine";

const pool = new ParserPool();
type Lang = "yaml" | "json" | "toml" | "dockerfile";
const rule = (keypath: Rule["keypath"], languages: Lang[], extra: Partial<Rule> = {}): Rule =>
  ({ id: "t.k", severity: "medium", languages, message: "m", keypath, ...extra }) as Rule;
async function lines(r: Rule, lang: Lang, src: string, file = "f") {
  return (await new RuleEngine(pool).runRules([r], new Map(), file, lang as never, src, () => {})).map((f) => f.startLine);
}

const POD = [
  "apiVersion: v1",
  "kind: Pod",
  "spec:",
  "  containers:",
  "    - name: a",
  "      securityContext:",
  "        privileged: true",
  "    - name: b",
  "      securityContext:",
  "        privileged: false",
  "---",
  "apiVersion: apps/v1",
  "kind: Deployment",
  "spec:",
  "  template:",
  "    spec:",
  "      containers:",
  "        - name: c",
  "          securityContext: { privileged: true }",
  "",
].join("\n");

describe("keypath rules (Plan 10 Task 1)", () => {
  it("yaml: a path with [*] finds the value at its line, per document", async () => {
    expect(await lines(rule({ path: "spec.containers[*].securityContext.privileged", equals: true }, ["yaml"]), "yaml", POD)).toEqual([7]);
  });
  it("yaml: ** matches any depth, including flow mappings", async () => {
    expect(await lines(rule({ path: "**.securityContext.privileged", equals: true }, ["yaml"]), "yaml", POD)).toEqual([7, 19]);
  });
  it("json: equals on a string value, comments allowed", async () => {
    const src = '{\n  // app settings\n  "AllowedHosts": "*",\n  "Logging": { "DetailedErrors": true }\n}\n';
    expect(await lines(rule({ path: "AllowedHosts", equals: "*" }, ["json"]), "json", src)).toEqual([3]);
    expect(await lines(rule({ path: "Logging.DetailedErrors", equals: true }, ["json"]), "json", src)).toEqual([4]);
  });
  it("toml: tables and dotted keys nest", async () => {
    const src = '[server]\nport = 8080\n[server.ssl]\nenabled = false\n[db]\nconn.password = "hunter2"\n';
    expect(await lines(rule({ path: "server.ssl.enabled", equals: false }, ["toml"]), "toml", src)).toEqual([4]);
    expect(await lines(rule({ path: "db.conn.password", matches: "^hunter" }, ["toml"]), "toml", src)).toEqual([6]);
  });
  it("a dotted key matches the equivalent path; a quoted segment matches one dotted key", async () => {
    const src = "server.error.include-stacktrace: always\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: \"false\"\n";
    expect(await lines(rule({ path: "server.error.include-stacktrace", equals: "always" }, ["yaml"]), "yaml", src)).toEqual([1]);
    expect(await lines(rule({ path: 'metadata.annotations."nginx.ingress.kubernetes.io/ssl-redirect"', equals: "false" }, ["yaml"]), "yaml", src)).toEqual([4]);
  });
  it("key-matches selects keys by name, matches / not-matches test the value", async () => {
    const src = 'db:\n  password: "s3cr3t-value"\n  user_password: "${DB_PASS}"\n  name: app\n';
    const r = rule({ path: "**.*", "key-matches": "password$", matches: ".", "not-matches": "^\\$\\{" }, ["yaml"]);
    expect(await lines(r, "yaml", src)).toEqual([2]);
  });
  it("also: every clause must match in the same document", async () => {
    const r = rule({ path: "spring.web.cors.allowed-origins", equals: "*", also: [{ path: "spring.web.cors.allow-credentials", equals: true }] }, ["yaml"]);
    expect(await lines(r, "yaml", "spring:\n  web:\n    cors:\n      allowed-origins: \"*\"\n      allow-credentials: true\n")).toEqual([4]);
    expect(await lines(r, "yaml", "spring:\n  web:\n    cors:\n      allowed-origins: \"*\"\n")).toEqual([]);
  });
  it("file-matches limits the rule to matching file paths", async () => {
    const r = rule({ path: "AllowedHosts", equals: "*" }, ["json"], { "file-matches": "appsettings[^/]*\\.json$" } as Partial<Rule>);
    expect(await lines(r, "json", '{"AllowedHosts": "*"}', "src/appsettings.Development.json")).toEqual([1]);
    expect(await lines(r, "json", '{"AllowedHosts": "*"}', "src/data.json")).toEqual([]);
  });
  it("dockerfile: an absent instruction reports at the final stage's FROM; a present one is silent", async () => {
    const r = rule({ path: "USER", absent: true }, ["dockerfile"]);
    expect(await lines(r, "dockerfile", "FROM node:20 AS build\nUSER app\nRUN npm ci\nFROM node:20-slim\nCOPY --from=build /app /app\nCMD [\"node\"]\n")).toEqual([4]);
    expect(await lines(r, "dockerfile", "FROM node:20\nUSER app\n")).toEqual([]);
  });
  it("dockerfile: instruction arguments are list items; line continuations are joined", async () => {
    const r = rule({ path: "USER[*]", matches: "^(root|0)(:|$)" }, ["dockerfile"]);
    expect(await lines(r, "dockerfile", "FROM alpine\nRUN apk add \\\n    curl\nUSER root\n")).toEqual([4]);
  });
});

describe("keypath-either (Plan 10 Task 2)", () => {
  const r = {
    id: "t.root", severity: "medium", languages: ["yaml", "dockerfile"], message: "m",
    "keypath-either": [
      { path: "USER", absent: true, languages: ["dockerfile"] },
      { path: "**.securityContext.runAsUser", equals: 0, languages: ["yaml"] },
      { path: "services.*.user", equals: "root", "file-matches": "compose" },
    ],
  } as unknown as Rule;
  it("each entry applies only to its languages / files; any entry reports", async () => {
    expect(await lines(r, "dockerfile", "FROM alpine\nRUN id\n")).toEqual([1]);
    expect(await lines(r, "yaml", "spec:\n  securityContext:\n    runAsUser: 0\n")).toEqual([3]);
    expect(await lines(r, "yaml", "services:\n  db:\n    user: root\n", "docker-compose.yml")).toEqual([3]);
    expect(await lines(r, "yaml", "services:\n  db:\n    user: root\n", "values.yml")).toEqual([]);
  });
  it("a line two entries both hit is reported once", async () => {
    const two = { ...r, "keypath-either": [{ path: "a", equals: 1 }, { path: "**.a", equals: 1 }] } as unknown as Rule;
    expect(await lines(two, "yaml", "a: 1\n")).toEqual([1]);
  });
  it("the loader accepts keypath-either and rejects an entry language the rule does not declare", () => {
    const base = "id: t.e\nseverity: low\nlanguages: [yaml]\nmessage: m\n";
    expect(parseRuleFile(base + "keypath-either:\n  - { path: a, equals: 1 }\n  - { path: b, languages: [yaml] }\n", "a.yaml").errors).toEqual([]);
    expect(parseRuleFile(base + "keypath-either:\n  - { path: a, languages: [json] }\n", "a.yaml").errors.length).toBeGreaterThan(0);
    expect(parseRuleFile(base + "keypath-either: []\n", "a.yaml").errors.length).toBeGreaterThan(0);
  });
});

describe("keypath final-review fixes (Plan 10)", () => {
  it("I2: [-1] is the last list item (the effective Dockerfile USER)", async () => {
    const r = rule({ path: "USER[-1]", matches: "^(root|0)(:|\\s|$)" }, ["dockerfile"]);
    expect(await lines(r, "dockerfile", "FROM alpine\nUSER root\nRUN apk add curl\nUSER app\n")).toEqual([]);
    expect(await lines(r, "dockerfile", "FROM alpine\nUSER app\nUSER root\n")).toEqual([3]);
  });
  it("I3: identical hits in different YAML documents get different fingerprints", async () => {
    const r = rule({ path: "spec.privileged", equals: true }, ["yaml"]);
    const fs = await new RuleEngine(pool).runRules([r], new Map(), "f.yaml", "yaml", "spec:\n  privileged: true\n---\nspec:\n  privileged: true\n", () => {});
    expect(fs).toHaveLength(2);
    expect(fs[0]!.fingerprint).not.toBe(fs[1]!.fingerprint);
  });
  it("I6: trail-not-matches drops a value under a matching ancestor key", async () => {
    const r = rule({ path: "**.password", matches: ".", "trail-not-matches": "^examples?$" }, ["yaml"]);
    const src = "db:\n  password: real-Pass-1\ncomponents:\n  schemas:\n    Login:\n      example:\n        password: P@ssw0rd123\n";
    expect(await lines(r, "yaml", src)).toEqual([2]);
  });
  it("I5: generated JSON (package-lock.json, *.min.json) is not analyzed", async () => {
    const r = rule({ path: "**.*", "key-matches": "integrity" }, ["json"]);
    expect(await lines(r, "json", '{"integrity": "sha512-x"}', "web/package-lock.json")).toEqual([]);
    expect(await lines(r, "json", '{"integrity": "sha512-x"}', "dist/app.min.json")).toEqual([]);
    expect(await lines(r, "json", '{"integrity": "sha512-x"}', "config.json")).toEqual([1]);
  });
});

describe("keypath loader validation (Plan 10 Task 1)", () => {
  const base = "id: t.k\nseverity: low\nlanguages: [yaml]\nmessage: m\n";
  it("accepts a keypath rule", () => {
    const { pack, errors } = parseRuleFile(base + "keypath:\n  path: a.b\n  equals: true\n", "a.yaml");
    expect(errors).toEqual([]);
    expect(pack!.rules[0]!.keypath).toEqual({ path: "a.b", equals: true });
  });
  it("rejects a keypath without a path, an unknown key, a bad regex, and a second rule kind", () => {
    for (const body of ["keypath:\n  equals: true\n", "keypath:\n  path: a\n  bogus: 1\n", "keypath:\n  path: a\n  matches: \"(\"\n", "keypath:\n  path: a\npattern: x\n"]) {
      expect(parseRuleFile(base + body, "a.yaml").errors.length, body).toBeGreaterThan(0);
    }
  });
});

describe("xml and properties config languages (Plan 12 Task 10)", () => {
  type TL = "xml" | "properties";
  const run = async (r: Rule, lang: TL, src: string) =>
    (await new RuleEngine(pool).runRules([r], new Map(), "f", lang as never, src, () => {})).map((f) => f.startLine);
  const kp = (keypath: Rule["keypath"], lang: TL): Rule => ({ id: "t.k", severity: "medium", languages: [lang], message: "m", keypath }) as Rule;

  it("web.config: an attribute under a dotted element name is reachable by its path, at its line", async () => {
    const src = '<?xml version="1.0"?>\n<configuration>\n  <system.web>\n    <httpCookies httpOnlyCookies="false"/>\n  </system.web>\n</configuration>\n';
    expect(await run(kp({ path: "configuration.system.web.httpCookies.@httpOnlyCookies", equals: "false" }, "xml"), "xml", src)).toEqual([4]);
  });

  it("repeated elements are a list; #text holds element text", async () => {
    const src = "<configuration>\n  <appSettings>\n    <add key=\"a\" value=\"1\"/>\n    <add key=\"debug\" value=\"true\"/>\n  </appSettings>\n  <mode>Off</mode>\n</configuration>\n";
    expect(await run(kp({ path: "configuration.appSettings.add[*].@value", equals: "true" }, "xml"), "xml", src)).toEqual([4]);
    expect(await run(kp({ path: "configuration.mode.#text", equals: "Off" }, "xml"), "xml", src)).toEqual([6]);
  });

  it("messy XML: BOM, prologue, DOCTYPE, comments, CDATA, entities, namespaced attributes, self-closing, truncation — never throws", async () => {
    const src = [
      String.fromCharCode(0xfeff) + "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
      "<!DOCTYPE manifest [ <!ENTITY x \"y\"> ]>",
      "<!-- <application android:debuggable=\"true\"/> is commented out -->",
      "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">",
      "  <application",
      "      android:debuggable=\"true\"",
      "      android:label=\"A &amp; B\">",
      "    <meta-data android:name=\"k\"/>",
      "    <script><![CDATA[ if (a < b) { x(); } ]]></script>",
      "  </application>",
      "  <uses-permission android:name=\"android.permission.INTERNET\"/>",
      "  <activity android:exported=\"true\"",
    ].join("\n");
    const docs = getLanguageSupport("xml" as never)!.textDocuments!(src);
    expect(docs).toHaveLength(1);
    expect(await run(kp({ path: "manifest.application.@android:debuggable", equals: "true" }, "xml"), "xml", src)).toEqual([6]);
    expect(await run(kp({ path: "manifest.application.@android:label", equals: "A & B" }, "xml"), "xml", src)).toEqual([7]);
    expect(await run(kp({ path: "manifest.application.script.#text", matches: "a < b" }, "xml"), "xml", src)).toEqual([9]);
    expect(await run(kp({ path: "manifest.uses-permission.@android:name", matches: "INTERNET" }, "xml"), "xml", src)).toEqual([11]);
    // Not a garbage parse: the unterminated trailing tag yields nothing, and a truncated document is still a document.
    expect(await run(kp({ path: "**.@android:exported" }, "xml"), "xml", src)).toEqual([]);
    for (const cut of [5, 40, 120, 200, 260, src.length - 3]) expect(() => getLanguageSupport("xml" as never)!.textDocuments!(src.slice(0, cut))).not.toThrow();
  });

  it(".properties: dotted keys reach the equivalent path; continuations, separators and comments", async () => {
    const src = "# comment\n! also a comment\nserver.error.include-stacktrace=always\nspring.datasource.password : hunter2\nlong.value = a \\\n    b\nplain value\n";
    expect(await run(kp({ path: "server.error.include-stacktrace", equals: "always" }, "properties"), "properties", src)).toEqual([3]);
    expect(await run(kp({ path: "spring.datasource.password", equals: "hunter2" }, "properties"), "properties", src)).toEqual([4]);
    expect(await run(kp({ path: "long.value", equals: "a b" }, "properties"), "properties", src)).toEqual([5]);
    expect(await run(kp({ path: "plain", equals: "value" }, "properties"), "properties", src)).toEqual([7]);
  });
});

describe("xml depth limit (Plan 13)", () => {
  it("very deep nesting neither throws nor loses the document's shallow findings", async () => {
    const deep = "<a>".repeat(50000) + "</a>".repeat(50000);
    const src = `<configuration>\n  <system.web>\n    <compilation debug="true" />\n  </system.web>\n  ${deep}\n</configuration>\n`;
    const warnings: string[] = [];
    const r = { id: "t.k", severity: "medium", languages: ["xml"], message: "m", keypath: { path: "configuration.system.web.compilation.@debug", equals: "true" } } as unknown as Rule;
    const found = await new RuleEngine(pool).runRules([r], new Map(), "web.config", "xml" as never, src, (m) => warnings.push(m));
    expect(found.map((f) => f.startLine)).toEqual([3]);
    const any = { ...r, keypath: { path: "**.@nothing" } } as unknown as Rule;
    await expect(new RuleEngine(pool).runRules([any], new Map(), "web.config", "xml" as never, src, () => {})).resolves.toEqual([]);
    expect(warnings.some((w) => /nest/i.test(w))).toBe(true);
  });
  it("an unclosed element inside the too-deep region does not swallow a shallow close tag (Plan 13 minor)", async () => {
    // 300 levels of <a>, plus a <b> below the cap that is never closed. Counting skipped
    // closes would let the deep </a>s consume the outermost </a>, leaving it open, and
    // the next sibling would be read as its child.
    const deep = "<a>".repeat(280) + "<b>" + "<a>".repeat(20) + "</a>".repeat(300);
    const src = `<configuration>\n  ${deep}\n  <system.web>\n    <compilation debug="true" />\n  </system.web>\n</configuration>\n`;
    const warnings: string[] = [];
    const r = { id: "t.k", severity: "medium", languages: ["xml"], message: "m", keypath: { path: "configuration.system.web.compilation.@debug", equals: "true" } } as unknown as Rule;
    const found = await new RuleEngine(pool).runRules([r], new Map(), "web.config", "xml" as never, src, (m) => warnings.push(m));
    expect(found.map((f) => f.startLine)).toEqual([4]);
    expect(warnings.some((w) => /nest/i.test(w))).toBe(true);
  });
});
