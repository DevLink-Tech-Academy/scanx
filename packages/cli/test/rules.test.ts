import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { discoverRuleFiles, loadDiscoveredRules } from "../src/rules-discovery.js";
import { runRulesList, runRulesLint, runRulesTest } from "../src/rules-cmd.js";

function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-rules-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), content, "utf8");
  }
  return root;
}

const BUILTIN_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "typescript");
const JAVA_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "java");
const GO_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "go");
const PHP_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "php");
const CSHARP_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "csharp");
const KOTLIN_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "kotlin");
const PYTHON_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "python");
const RUBY_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "ruby");
const IAC_PACK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "rules", "iac");

/**
 * Every built-in pack: its directory, the EXACT sorted rule-id list it ships,
 * and how many fixture files its sweep runs. One row per pack so a task that
 * adds rules edits one line pair here (a sanctioned pin change, named in its
 * commit) instead of seven hand-written tests.
 */
const PACKS: { name: string; dir: string; ids: string[]; fixtures: number }[] = [
  { name: "iac", dir: IAC_PACK_DIR, fixtures: 39, ids: [
    "iac.allowed-hosts-wildcard", "iac.android-manifest", "iac.aspnet-config", "iac.container-privileged",
    "iac.container-root", "iac.cors-config", "iac.debug-config", "iac.java-webxml", "iac.public-bucket",
    "iac.rails-secret", "iac.secret-in-config", "iac.tls-config",
  ] },
  { name: "typescript", dir: BUILTIN_PACK_DIR, fixtures: 84, ids: [
    "js.autoescape-disabled", "js.cert-validation-disabled", "js.cleartext-http", "js.clickjacking-disabled",
    "js.client-template-injection", "js.cmd-injection", "js.code-injection", "js.connection-string-injection",
    "js.cors-permissive", "js.cors-reflection", "js.csrf-disabled", "js.csrf-missing",
    "js.debug-enabled", "js.deserialization", "js.dynamic-code", "js.el-injection",
    "js.entity-exposure", "js.eval-injection", "js.file-inclusion", "js.file-upload-path",
    "js.file-write", "js.format-string", "js.graphql-injection", "js.grpc-insecure",
    "js.hardcoded-credential", "js.hardcoded-crypto-key", "js.header-injection", "js.host-header-injection",
    "js.idor-candidate", "js.insecure-cookie", "js.insecure-random", "js.insecure-tempfile",
    "js.jwt-unverified", "js.ldap-injection", "js.mass-assignment", "js.nosql-injection",
    "js.nosql-where-injection", "js.open-redirect", "js.path-traversal", "js.plaintext-password-compare",
    "js.plaintext-storage", "js.prototype-pollution", "js.rate-limit-missing", "js.redos",
    "js.regex-injection", "js.role-from-request", "js.route-missing-authz", "js.route-unauthenticated",
    "js.sensitive-field-serialized", "js.sensitive-log", "js.session-fixation", "js.sql-injection",
    "js.sql-injection-stored", "js.ssrf", "js.stacktrace-exposure", "js.static-iv",
    "js.tainted-allocation", "js.template-injection", "js.toctou-file", "js.unkeyed-header-reflection",
    "js.unsafe-reflection", "js.unsafe-yaml-load", "js.user-enumeration", "js.weak-cipher",
    "js.weak-hash-md5", "js.weak-hash-sha1", "js.weak-tls-version", "js.websocket-origin",
    "js.xpath-injection", "js.xss-dom", "js.xss-response", "js.xxe-enabled",
    "js.zip-slip",
  ] },
  { name: "java", dir: JAVA_PACK_DIR, fixtures: 82, ids: [
    "java.autoescape-disabled", "java.cert-validation-disabled", "java.cleartext-http", "java.clickjacking-disabled",
    "java.cmd-injection", "java.code-injection", "java.connection-string-injection", "java.cors-permissive",
    "java.cors-reflection", "java.csrf-disabled", "java.csrf-missing", "java.debug-enabled",
    "java.deserialization", "java.el-injection", "java.entity-exposure", "java.file-inclusion",
    "java.file-upload-path", "java.file-write", "java.format-string", "java.graphql-injection",
    "java.grpc-insecure", "java.hardcoded-credential", "java.hardcoded-crypto-key", "java.header-injection",
    "java.host-header-injection", "java.idor-candidate", "java.insecure-cookie", "java.insecure-random",
    "java.insecure-tempfile", "java.jwt-unverified", "java.ldap-injection", "java.mass-assignment",
    "java.nosql-injection", "java.open-redirect", "java.path-traversal", "java.plaintext-password-compare",
    "java.plaintext-storage", "java.polymorphic-json", "java.rate-limit-missing", "java.redos",
    "java.regex-injection", "java.role-from-request", "java.route-missing-authz", "java.route-unauthenticated",
    "java.sensitive-field-serialized", "java.sensitive-log", "java.session-fixation", "java.sql-injection",
    "java.sql-injection-stored", "java.ssrf", "java.stacktrace-exposure", "java.static-iv",
    "java.tainted-allocation", "java.template-injection", "java.toctou-file", "java.unbounded-read",
    "java.unkeyed-header-reflection", "java.unsafe-memory", "java.unsafe-reflection", "java.unsafe-yaml-load",
    "java.user-enumeration", "java.weak-cipher", "java.weak-hash-md5", "java.weak-hash-sha1",
    "java.weak-tls-version", "java.websocket-origin", "java.webview-code-loading", "java.xpath-injection",
    "java.xss", "java.xxe-enabled", "java.zip-slip",
  ] },
  { name: "go", dir: GO_PACK_DIR, fixtures: 65, ids: [
    "go.cert-validation-disabled", "go.cleartext-http", "go.cmd-injection", "go.code-injection",
    "go.connection-string-injection", "go.cors-permissive", "go.cors-reflection", "go.csrf-missing",
    "go.debug-enabled", "go.el-injection", "go.entity-exposure", "go.file-upload-path",
    "go.file-write", "go.format-string", "go.graphql-injection", "go.grpc-insecure",
    "go.hardcoded-credential", "go.hardcoded-crypto-key", "go.header-injection", "go.host-header-injection",
    "go.idor-candidate", "go.insecure-cookie", "go.insecure-random", "go.insecure-tempfile",
    "go.jwt-unverified", "go.ldap-injection", "go.mass-assignment", "go.nosql-injection",
    "go.open-redirect", "go.path-traversal", "go.plaintext-password-compare", "go.rate-limit-missing",
    "go.redos", "go.regex-injection", "go.role-from-request", "go.route-missing-authz",
    "go.route-unauthenticated", "go.sensitive-field-serialized", "go.sensitive-log", "go.session-fixation",
    "go.shell-injection", "go.sql-injection", "go.sql-injection-stored", "go.ssrf",
    "go.stacktrace-exposure", "go.static-iv", "go.tainted-allocation", "go.template-injection",
    "go.toctou-file", "go.unbounded-read", "go.unkeyed-header-reflection", "go.unsafe-memory",
    "go.unsafe-reflection", "go.user-enumeration", "go.weak-cipher", "go.weak-hash-md5",
    "go.weak-hash-sha1", "go.weak-tls-version", "go.websocket-origin", "go.xpath-injection",
    "go.xss", "go.zip-slip",
  ] },
  { name: "php", dir: PHP_PACK_DIR, fixtures: 73, ids: [
    "php.autoescape-disabled", "php.cert-validation-disabled", "php.cleartext-http", "php.clickjacking-disabled",
    "php.cmd-injection", "php.code-injection", "php.connection-string-injection", "php.cors-permissive",
    "php.cors-reflection", "php.csrf-disabled", "php.csrf-missing", "php.debug-enabled",
    "php.deserialization", "php.el-injection", "php.entity-exposure", "php.file-inclusion",
    "php.file-write", "php.format-string", "php.graphql-injection", "php.grpc-insecure",
    "php.hardcoded-credential", "php.hardcoded-crypto-key", "php.header-injection", "php.host-header-injection",
    "php.idor-candidate", "php.insecure-cookie", "php.insecure-random", "php.insecure-tempfile",
    "php.jwt-unverified", "php.ldap-injection", "php.mass-assignment", "php.nosql-injection",
    "php.open-redirect", "php.path-traversal", "php.plaintext-password-compare", "php.rate-limit-missing",
    "php.redos", "php.regex-injection", "php.role-from-request", "php.route-missing-authz",
    "php.route-unauthenticated", "php.sensitive-field-serialized", "php.sensitive-log", "php.session-fixation",
    "php.sql-injection", "php.sql-injection-stored", "php.ssrf", "php.stacktrace-exposure",
    "php.static-iv", "php.tainted-allocation", "php.template-injection", "php.toctou-file",
    "php.unkeyed-header-reflection", "php.unsafe-memory", "php.unsafe-reflection", "php.unsafe-yaml-load",
    "php.user-enumeration", "php.weak-cipher", "php.weak-hash-md5", "php.weak-hash-sha1",
    "php.weak-tls-version", "php.xpath-injection", "php.xss", "php.xxe",
    "php.xxe-enabled", "php.zip-slip",
  ] },
  { name: "csharp", dir: CSHARP_PACK_DIR, fixtures: 88, ids: [
    "cs.aspx-event-validation-off", "cs.aspx-validate-request-off", "cs.aspx-viewstate-mac-off", "cs.autoescape-disabled",
    "cs.cert-validation-disabled", "cs.cleartext-http", "cs.clickjacking-disabled", "cs.cmd-injection",
    "cs.code-injection", "cs.connection-string-injection", "cs.cors-permissive", "cs.cors-reflection",
    "cs.csrf-disabled", "cs.csrf-missing", "cs.debug-enabled", "cs.deserialization",
    "cs.el-injection", "cs.entity-exposure", "cs.file-inclusion", "cs.file-upload-path",
    "cs.file-write", "cs.format-string", "cs.graphql-injection", "cs.grpc-insecure",
    "cs.hardcoded-credential", "cs.hardcoded-crypto-key", "cs.header-injection", "cs.host-header-injection",
    "cs.idor-candidate", "cs.insecure-cookie", "cs.insecure-random", "cs.insecure-tempfile",
    "cs.jwt-unverified", "cs.ldap-injection", "cs.mass-assignment", "cs.nosql-injection",
    "cs.open-redirect", "cs.path-traversal", "cs.plaintext-password-compare", "cs.plaintext-storage",
    "cs.polymorphic-json", "cs.rate-limit-missing", "cs.redos", "cs.regex-injection",
    "cs.role-from-request", "cs.route-missing-authz", "cs.route-unauthenticated", "cs.sensitive-field-serialized",
    "cs.sensitive-log", "cs.session-fixation", "cs.sql-injection", "cs.sql-injection-stored",
    "cs.ssrf", "cs.stacktrace-exposure", "cs.static-iv", "cs.tainted-allocation",
    "cs.template-injection", "cs.toctou-file", "cs.unkeyed-header-reflection", "cs.unsafe-memory",
    "cs.unsafe-reflection", "cs.user-enumeration", "cs.view-bind-eval", "cs.view-form-no-antiforgery",
    "cs.view-raw-output", "cs.view-script-context", "cs.view-url-attribute", "cs.weak-cipher",
    "cs.weak-hash-md5", "cs.weak-hash-sha1", "cs.weak-tls-version", "cs.xpath-injection",
    "cs.xss", "cs.xxe-enabled", "cs.zip-slip",
  ] },
  { name: "kotlin", dir: KOTLIN_PACK_DIR, fixtures: 81, ids: [
    "kt.autoescape-disabled", "kt.cert-validation-disabled", "kt.cleartext-http", "kt.clickjacking-disabled",
    "kt.cmd-injection", "kt.code-injection", "kt.connection-string-injection", "kt.cors-permissive",
    "kt.cors-reflection", "kt.csrf-disabled", "kt.csrf-missing", "kt.debug-enabled",
    "kt.deserialization", "kt.el-injection", "kt.entity-exposure", "kt.file-inclusion",
    "kt.file-upload-path", "kt.file-write", "kt.format-string", "kt.graphql-injection",
    "kt.grpc-insecure", "kt.hardcoded-credential", "kt.hardcoded-crypto-key", "kt.header-injection",
    "kt.host-header-injection", "kt.idor-candidate", "kt.insecure-cookie", "kt.insecure-random",
    "kt.insecure-tempfile", "kt.jwt-unverified", "kt.ldap-injection", "kt.mass-assignment",
    "kt.nosql-injection", "kt.open-redirect", "kt.path-traversal", "kt.plaintext-password-compare",
    "kt.plaintext-storage", "kt.polymorphic-json", "kt.rate-limit-missing", "kt.redos",
    "kt.regex-injection", "kt.role-from-request", "kt.route-missing-authz", "kt.route-unauthenticated",
    "kt.sensitive-field-serialized", "kt.sensitive-log", "kt.session-fixation", "kt.sql-injection",
    "kt.sql-injection-stored", "kt.ssrf", "kt.stacktrace-exposure", "kt.static-iv",
    "kt.tainted-allocation", "kt.template-injection", "kt.toctou-file", "kt.unbounded-read",
    "kt.unkeyed-header-reflection", "kt.unsafe-memory", "kt.unsafe-reflection", "kt.unsafe-yaml-load",
    "kt.user-enumeration", "kt.weak-cipher", "kt.weak-hash-md5", "kt.weak-hash-sha1",
    "kt.weak-tls-version", "kt.websocket-origin", "kt.webview-code-loading", "kt.xpath-injection",
    "kt.xss", "kt.xxe-enabled", "kt.zip-slip",
  ] },
  { name: "python", dir: PYTHON_PACK_DIR, fixtures: 76, ids: [
    "py.autoescape-disabled", "py.cert-validation-disabled", "py.cleartext-http", "py.clickjacking-disabled",
    "py.cmd-injection", "py.code-injection", "py.connection-string-injection", "py.cors-permissive",
    "py.cors-reflection", "py.csrf-disabled", "py.csrf-missing", "py.debug-enabled",
    "py.deserialization", "py.entity-exposure", "py.file-inclusion", "py.file-upload-path",
    "py.file-write", "py.format-string", "py.graphql-injection", "py.grpc-insecure",
    "py.hardcoded-credential", "py.hardcoded-crypto-key", "py.header-injection", "py.host-header-injection",
    "py.idor-candidate", "py.insecure-cookie", "py.insecure-random", "py.insecure-tempfile",
    "py.jwt-unverified", "py.ldap-injection", "py.mass-assignment", "py.nosql-injection",
    "py.open-redirect", "py.path-traversal", "py.permissive-hosts", "py.plaintext-password-compare",
    "py.rate-limit-missing", "py.redos", "py.regex-injection", "py.role-from-request",
    "py.route-missing-authz", "py.route-unauthenticated", "py.sensitive-field-serialized", "py.sensitive-log",
    "py.session-fixation", "py.sql-injection", "py.sql-injection-stored", "py.ssrf",
    "py.stacktrace-exposure", "py.static-iv", "py.tainted-allocation", "py.template-injection",
    "py.toctou-file", "py.unbounded-read", "py.unkeyed-header-reflection", "py.unsafe-memory",
    "py.unsafe-reflection", "py.unsafe-yaml-load", "py.user-enumeration", "py.weak-cipher",
    "py.weak-hash-md5", "py.weak-hash-sha1", "py.weak-tls-version", "py.websocket-origin",
    "py.xpath-injection", "py.xss", "py.xxe", "py.xxe-enabled",
    "py.zip-slip",
  ] },
  { name: "ruby", dir: RUBY_PACK_DIR, fixtures: 57, ids: [
    "rb.autoescape-disabled", "rb.cert-validation-disabled", "rb.cleartext-http", "rb.cleartext-http-production",
    "rb.clickjacking-disabled", "rb.cmd-injection", "rb.code-injection", "rb.cors-permissive",
    "rb.cors-reflection", "rb.csrf-disabled", "rb.debug-enabled", "rb.deserialization",
    "rb.file-inclusion", "rb.file-upload-path", "rb.file-write", "rb.format-string",
    "rb.grpc-insecure", "rb.hardcoded-credential", "rb.hardcoded-crypto-key", "rb.header-injection",
    "rb.host-header-injection", "rb.insecure-cookie", "rb.insecure-random", "rb.jwt-unverified",
    "rb.ldap-injection", "rb.mass-assignment", "rb.open-redirect", "rb.open-redirect-other-host",
    "rb.path-traversal", "rb.permissive-hosts", "rb.plaintext-password-compare", "rb.polymorphic-json",
    "rb.redos", "rb.regex-injection", "rb.role-from-request", "rb.sensitive-log",
    "rb.sql-injection", "rb.ssrf", "rb.stacktrace-exposure", "rb.static-iv",
    "rb.template-injection", "rb.unsafe-reflection", "rb.unsafe-yaml-load", "rb.weak-cipher",
    "rb.weak-hash-md5", "rb.weak-hash-sha1", "rb.weak-tls-version", "rb.websocket-origin",
    "rb.xpath-injection", "rb.xss", "rb.xxe-enabled", "rb.yaml-unsafe-load",
    "rb.zip-slip",
  ] },
];

describe("discoverRuleFiles / loadDiscoveredRules", () => {
  it("finds the built-in pack plus a repo's .scanx/rules/** packs", async () => {
    const root = repo({
      ".scanx/rules/custom.yaml": [
        "id: custom.no-foo",
        "severity: low",
        "languages: [typescript]",
        "message: no foo allowed",
        "pattern: foo()",
      ].join("\n"),
    });
    const files = await discoverRuleFiles(root);
    expect(files.some((f) => f.file.endsWith("base.yaml"))).toBe(true);
    expect(files.some((f) => f.file.endsWith("custom.yaml"))).toBe(true);

    const warnings: string[] = [];
    const { rules, extraSources } = await loadDiscoveredRules(root, (m) => warnings.push(m));
    const ids = rules.map((r) => r.id).sort();
    expect(ids).toEqual([...PACKS.flatMap((p) => p.ids), "custom.no-foo"].sort());
    // The built-in php pack's rules each use $UPPERCASE metavariable syntax
    // and would otherwise produce one informational php-metavar-collision
    // warning per php rule (spec §5) — but built-in-origin WARNING-level
    // lint notes are suppressed at loadDiscoveredRules (Task 7 fix round):
    // the built-in pack is pre-vetted, shipped content, so this stays silent.
    expect(warnings).toEqual([]);
    // Every built-in pack ships its shared request-source set via
    // extends-sources (Plan 7 Task 2): one entry per language id it names.
    expect([...extraSources.keys()].sort()).toEqual([
      "aspx", "csharp", "go", "java", "javascript", "kotlin", "php", "python", "razor", "ruby", "tsx", "typescript",
    ]);
  });

  it("origin-based lint suppression: a repo php rule with a metavar still warns; the built-in pack does not", async () => {
    const root = repo({
      ".scanx/rules/repo-php.yaml": [
        "id: repo.php-mv",
        "severity: high",
        "languages: [php]",
        "message: m",
        "pattern: \"md5($X)\"",
      ].join("\n"),
    });
    const warnings: string[] = [];
    const { rules } = await loadDiscoveredRules(root, (m) => warnings.push(m));
    expect(rules.some((r) => r.id === "repo.php-mv")).toBe(true);
    const mvWarnings = warnings.filter((w) => /metavariable syntax/.test(w));
    // Exactly one: the repo rule's own note. None of the built-in php pack's
    // five rules (also loaded here) produce one — origin, not content,
    // decides visibility.
    expect(mvWarnings).toHaveLength(1);
    expect(mvWarnings[0]).toContain("repo-php.yaml");
  });

  it("finds only the built-in pack when a repo has no .scanx/rules directory", async () => {
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const { rules } = await loadDiscoveredRules(root, () => {});
    expect(rules.map((r) => r.id).sort()).toEqual(PACKS.flatMap((p) => p.ids).sort());
  });
});

describe("runRulesList", () => {
  it("tags built-in rules and repo rules with their origin, exit 0", async () => {
    const root = repo({
      ".scanx/rules/custom.yaml": [
        "id: custom.no-foo", "severity: low", "languages: [typescript]",
        "message: no foo allowed", "pattern: foo()",
      ].join("\n"),
    });
    const r = await runRulesList(root);
    expect(r.exitCode).toBe(0);
    expect(r.output).toMatch(/js\.eval-injection\s+high.*built-in/);
    expect(r.output).toMatch(/custom\.no-foo\s+low.*repo/);
    expect(r.output).toContain("taint"); // js.cmd-injection / js.sql-injection
    expect(r.output).toContain("pattern"); // js.eval-injection / js.weak-hash-md5
  });
});

describe("runRulesLint", () => {
  it("exits 0 with only the (valid) built-in pack", async () => {
    const root = repo({ "src/ok.ts": "export const x = 1;\n" });
    const r = await runRulesLint(root);
    expect(r.exitCode).toBe(0);
  });

  it("exits 1 and reports the bad rule when a repo pack is invalid", async () => {
    const root = repo({
      ".scanx/rules/bad.yaml": "id: BAD ID\nseverity: nope\nlanguages: [klingon]\npattern: x\n",
    });
    const r = await runRulesLint(root);
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain("bad.yaml");
  });

  it("prints a warning (not exit 1) for a degenerate bare-metavariable pattern", async () => {
    const root = repo({
      ".scanx/rules/degenerate.yaml": [
        "id: custom.bare-mv", "severity: low", "languages: [typescript]",
        "message: matches everything", "pattern: $X",
      ].join("\n"),
    });
    const r = await runRulesLint(root);
    expect(r.exitCode).toBe(0);
    expect(r.output).toMatch(/warning:.*bare metavariable/);
  });
});

describe("runRulesTest", () => {
  // The rule pattern deliberately does not collide with any built-in-pack
  // pattern (eval/createHash/exec/query): built-in rules are always among the
  // "discovered rules" a fixture is checked against, alongside this repo rule.
  const CUSTOM_RULE = [
    "id: t.insecure-call", "severity: high", "languages: [typescript]",
    "message: runInsecure() is dangerous", "pattern: runInsecure($X)",
  ].join("\n");

  it("passes a good fixture pair: a vulnerable annotated line plus a clean file", async () => {
    const root = repo({
      ".scanx/rules/custom.yaml": CUSTOM_RULE,
      ".scanx/rules/fixtures/vuln.ts": "runInsecure(input); // expect-finding: t.insecure-call\n",
      ".scanx/rules/fixtures/clean.ts": "export const ok = 1;\n",
    });
    const r = await runRulesTest(root);
    expect(r.exitCode).toBe(0);
    expect(r.output).toContain("2 fixture(s) passed");
  });

  it("accepts several expect-finding markers on one line (two rules legitimately firing on one sink)", async () => {
    const SECOND = [
      "id: t.insecure-call-2", "severity: high", "languages: [typescript]",
      "message: also dangerous", "pattern: runInsecure($X)",
    ].join("\n");
    const root = repo({
      ".scanx/rules/custom.yaml": CUSTOM_RULE,
      ".scanx/rules/second.yaml": SECOND,
      ".scanx/rules/fixtures/both.ts": "runInsecure(input); // expect-finding: t.insecure-call expect-finding: t.insecure-call-2\n",
    });
    const r = await runRulesTest(root);
    expect(r.output).toContain("1 fixture(s) passed");
    expect(r.exitCode).toBe(0);
    // control: naming only one of the two leaves the other unexpected
    const one = repo({
      ".scanx/rules/custom.yaml": CUSTOM_RULE,
      ".scanx/rules/second.yaml": SECOND,
      ".scanx/rules/fixtures/one.ts": "runInsecure(input); // expect-finding: t.insecure-call\n",
    });
    const r1 = await runRulesTest(one);
    expect(r1.exitCode).toBe(1);
    expect(r1.output).toMatch(/unexpected finding 't\.insecure-call-2'/);
  });

  it("scanx-fixture-ignore: a file opts out of adjudicating the named rules (globs), expectations still hold (Plan 9)", async () => {
    const SECOND = [
      "id: t.route-noise", "severity: low", "languages: [typescript]",
      "message: broad", "pattern: runInsecure($X)",
    ].join("\n");
    const root = repo({
      ".scanx/rules/custom.yaml": CUSTOM_RULE,
      ".scanx/rules/second.yaml": SECOND,
      ".scanx/rules/fixtures/scoped.ts": "// scanx-fixture-ignore: t.route-*\nrunInsecure(input); // expect-finding: t.insecure-call\n",
    });
    const r = await runRulesTest(root);
    expect(r.output).toContain("1 fixture(s) passed");
    expect(r.exitCode).toBe(0);
    // an ignored rule is only ignored when it is unexpected: a named expectation still has to fire
    const miss = repo({
      ".scanx/rules/custom.yaml": CUSTOM_RULE,
      ".scanx/rules/fixtures/miss.ts": "// scanx-fixture-ignore: t.insecure-*\nconst x = 1; // expect-finding: t.insecure-call\n",
    });
    expect((await runRulesTest(miss)).exitCode).toBe(1);
  });

  it("each fixture file is its own project: if-/unless-project-contains apply per fixture (Plan 12)", async () => {
    const GATED = [
      "id: t.gated", "severity: low", "languages: [typescript]", "message: gated",
      "pattern: runInsecure($X)", "if-project-contains: 'useCookies()'", "unless-project-contains: 'installGuard()'",
    ].join("\n");
    const root = repo({
      ".scanx/rules/gated.yaml": GATED,
      ".scanx/rules/fixtures/met.ts": "useCookies();\nrunInsecure(input); // expect-finding: t.gated\n",
      ".scanx/rules/fixtures/unmet.ts": "runInsecure(input);\n",
      ".scanx/rules/fixtures/vetoed.ts": "useCookies();\ninstallGuard();\nrunInsecure(input);\n",
    });
    const r = await runRulesTest(root);
    expect(r.output).toContain("3 fixture(s) passed");
    expect(r.exitCode).toBe(0);
  });

  it("fails when an annotated finding is missing", async () => {
    const root = repo({
      ".scanx/rules/custom.yaml": CUSTOM_RULE,
      // annotated, but the rule can never fire here: no runInsecure() call at all.
      ".scanx/rules/fixtures/missing.ts": "// expect-finding: t.insecure-call\nconst x = 1;\n",
    });
    const r = await runRulesTest(root);
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain("t.insecure-call");
    expect(r.output).toMatch(/not produced/);
  });

  it("fails on an unexpected (unannotated) finding", async () => {
    const root = repo({
      ".scanx/rules/custom.yaml": CUSTOM_RULE,
      ".scanx/rules/fixtures/surprise.ts": "runInsecure(input);\n",
    });
    const r = await runRulesTest(root);
    expect(r.exitCode).toBe(1);
    expect(r.output).toMatch(/unexpected finding/);
  });

  it("ignores an unrelated fixtures/ directory outside .scanx/rules (e.g. test/fixtures)", async () => {
    // A repo commonly has its own unrelated fixtures/ dirs (test doubles,
    // sample data, ...). The built-in pack's eval() rule would flag this
    // file if it were mistakenly swept up as a scanx rule fixture.
    const root = repo({ "test/fixtures/sample.ts": "eval(input);\n" });
    const r = await runRulesTest(root);
    expect(r.exitCode).toBe(0);
    expect(r.output).toContain("0 fixture(s) passed");
  });
});

describe("built-in pack fixtures (scanner's own CI)", () => {
  for (const pack of PACKS) {
    it(`${pack.name} pack ships exactly its pinned rules and all ${pack.fixtures} fixtures pass`, async () => {
      const { rules } = await loadDiscoveredRules(process.cwd(), () => {});
      const prefix = pack.ids[0]!.split(".")[0] + ".";
      expect(rules.map((r) => r.id).filter((id) => id.startsWith(prefix)).sort()).toEqual(pack.ids);
      const r = await runRulesTest(pack.dir);
      expect(r.exitCode).toBe(0);
      expect(r.output).toContain(`${pack.fixtures} fixture(s) passed`);
    }, 60000);
  }

  // `rules test` matches file-matches against the fixture's basename, so the
  // ruby pack holds only one production.rb (the finding); its silent twin, a
  // production environment that enables force_ssl, is checked here.
  it("ruby: a production.rb that enables force_ssl is silent (rb.cleartext-http-production twin)", async () => {
    const root = repo({
      ".scanx/rules/fixtures/production.rb": [
        "Rails.application.configure do",
        "  config.eager_load = true",
        "  config.consider_all_requests_local = false",
        "  config.assume_ssl = true",
        "  config.force_ssl = true",
        "  config.ssl_options = { redirect: { exclude: ->(request) { request.path == \"/up\" } } }",
        "  config.hosts = [\"example.com\", /.*\\.example\\.com/]",
        "end",
        "",
        "Railsgoat::Application.configure do",
        "  config.force_ssl = ENV.fetch(\"FORCE_SSL\", \"true\") == \"true\"",
        "end",
      ].join("\n") + "\n",
    });
    const r = await runRulesTest(root);
    expect(r.output).toContain("1 fixture(s) passed");
    expect(r.exitCode).toBe(0);
  }, 60000);
});

describe("no-hardcoding guard (rules-cmd.ts)", () => {
  // Mirrors packages/sast/test/analyzer.test.ts's and
  // packages/rules-engine/test/taint.test.ts's executor-invariant guards:
  // rules-cmd.ts consumes detectLanguage/LanguageId (extensions come from
  // @scanx-sec/parser's EXT_MAP) and must never re-hardcode a grammar node type
  // or a language/extension literal of its own.
  it("does not inline grammar node-type literals or language names", () => {
    const src = readFileSync(fileURLToPath(new URL("../src/rules-cmd.ts", import.meta.url)), "utf8");
    // No quoted snake_case grammar node type, in any of the three JS quotings.
    expect(src).not.toMatch(/['"`][a-z][a-z0-9]*(_[a-z0-9]+)+['"`]/);
    // No language-specific knowledge: detectLanguage owns extensions, executors own syntax.
    for (const t of ["typescript", "javascript", "python", "tsx", "java", ".ts", ".py"]) {
      for (const q of ['"', "'", "`"]) {
        expect(src, `rules-cmd.ts must not hardcode ${q}${t}${q}`).not.toContain(`${q}${t}${q}`);
      }
    }
  });
});

describe("rule metadata (Plan 14)", () => {
  it("every built-in code-language rule declares a cwe and an owasp category", async () => {
    const { rules } = await loadDiscoveredRules(process.cwd(), () => {});
    const missing = rules.filter((r) => !r.id.startsWith("iac.") && (!r.cwe || !r.owasp)).map((r) => r.id);
    expect(missing).toEqual([]);
  });
  it("the route heuristics declare their root-cause groups in every pack", async () => {
    const { rules } = await loadDiscoveredRules(process.cwd(), () => {});
    const want: Record<string, "project" | "file"> = {
      "route-missing-authz": "project", "route-unauthenticated": "project",
      "csrf-missing": "project", "rate-limit-missing": "project", "idor-candidate": "file",
    };
    const wrong = rules
      .filter((r) => want[r.id.slice(r.id.indexOf(".") + 1)] !== undefined)
      .filter((r) => r.group?.by !== want[r.id.slice(r.id.indexOf(".") + 1)] || !r.group?.title)
      .map((r) => r.id);
    expect(wrong).toEqual([]);
    expect(rules.filter((r) => r.group).length).toBe(36);
  });
  it("built-in discovery skips the family registry (it is not a rule pack)", async () => {
    const files = await discoverRuleFiles(process.cwd());
    expect(files.some((f) => f.file.replace(/\\/g, "/").endsWith("/families.yaml"))).toBe(false);
    expect(files.some((f) => f.file.replace(/\\/g, "/").endsWith("/csharp/base.yaml"))).toBe(true);
  });
  it("no built-in constraint regex is invalid (an invalid one is dropped with a warning and the rule never fires)", async () => {
    const { output } = await runRulesLint(process.cwd());
    expect(output.split("\n").filter((l) => /not a valid regular expression/.test(l))).toEqual([]);
  });
});
