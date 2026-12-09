import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SecretsAnalyzer, findEntropySecrets, isPlaceholderValue, isIgnorablePath } from "@scanx-sec/secrets";
import { loadConfig } from "@scanx-sec/core";

// All values below are synthetic.
const REAL = "Zx9Kq2Lm8Np4Rt6Vb1Wc3Yd5";

function setup(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-fp-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(join(abs, ".."), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
  return root;
}
async function scan(files: Record<string, string>, analyzer = new SecretsAnalyzer()) {
  const root = setup(files);
  return analyzer.run({ rootDir: root, files: Object.keys(files) }, { config: loadConfig(root), warn: () => {}, reportSkip: () => {} });
}

describe("S1: expansions are placeholders", () => {
  it("values that are or start with a shell / template expansion", () => {
    for (const v of ["${BLUEEDGE_MINIO_ROOT_PASSWORD:-}", "${2:?--password needs a value}", "$(random_secret 40)",
      "$(env_val DB_PASSWORD)", "$PGPASSWORD", "{{ vault_db_password }}", "%(password)s", "#{secretValue}"])
      expect(isPlaceholderValue(v), v).toBe(true);
  });
  it("a literal that merely begins with $ is not an expansion", () => {
    expect(isPlaceholderValue("$ecretP4ssw0rd!x9")).toBe(false);
  });
  it("entropy hits on expansion values are dropped; a $-leading literal is reported medium", async () => {
    const fs = await scan({
      "deploy/install.sh": [
        'ROOT_PASSWORD="${BLUEEDGE_MINIO_ROOT_PASSWORD:-}"',
        '--root-password)    ROOT_PASSWORD="${2:?--root-password needs a value}"; shift 2 ;;',
        'GENERATED_SECRET="$(random_secret 40)"',
        'export PGPASSWORD="$(env_val BLUEEDGE_UNITTEST_DB_PASSWORD)"',
        'DB_PASSWORD="$ecretP4ssw0rd!x9Q"',
      ].join("\n"),
      "deploy/vector.yaml": '#     default_token: "${SPLUNK_HEC_TOKEN}"\n',
    });
    expect(fs.map((f) => `${f.file}:${f.startLine}:${f.severity}`)).toEqual(["deploy/install.sh:5:medium"]);
  });
  it("url credentials whose password is an expansion are placeholders (info); a literal one is not", async () => {
    const fs = await scan({
      "deploy/superset.sh": [
        'META_URI="postgresql+psycopg2://${META_DB_USER}:${META_DB_PASSWORD}@${META_DB_HOST}:${META_DB_PORT}/${META_DB_NAME}"',
        'ERP_URI="postgresql://${ERP_ROLE}:Lit3ralPassw0rd@db.internal:5432/erp"',
      ].join("\n"),
    });
    expect(fs.filter((f) => f.ruleId === "secrets-url-credentials").map((f) => `${f.startLine}:${f.severity}`)).toEqual(["1:info", "2:high"]);
  });
  it("S1b: shell pipelines and whitespace-led values are not secrets (quote re-anchoring)", () => {
    expect(findEntropySecrets(`p=\\$(grep -E '^MINIO_ROOT_PASSWORD=' /etc/default/minio | tail -n1 | cut -d= -f2- | tr -d '\\"')`)).toEqual([]);
    expect(findEntropySecrets(`ROOT_PASSWORD="$(on_sh "$node" "grep -E '^MINIO_ROOT_PASSWORD=' /etc/default/minio | tail -n1")"`)).toEqual([]);
    expect(findEntropySecrets(`password = "  ${REAL}"`)).toEqual([]);
    expect(findEntropySecrets(`password = "${REAL}"`)).toHaveLength(1);
  });
});

describe("review fixes: secrets must still flag", () => {
  it("I6: an expansion's non-empty DEFAULT is checked; ${X}, ${X:-}, ${X:} and ${X:?msg} are placeholders", () => {
    expect(findEntropySecrets(`db_password = "\${DB_PASSWORD:${REAL}}"`)).toHaveLength(1);
    expect(findEntropySecrets(`DB_PASSWORD="\${DB_PASSWORD:-${REAL}}"`)).toHaveLength(1);
    expect(findEntropySecrets(`spring_password: "\${db.password:${REAL}}"`).map((h) => h.value)).toEqual([REAL]);
    for (const v of ["${DB_PASSWORD_VALUE}", "${DB_PASSWORD_VALUE:-}", "${DB_PASSWORD_VALUE:}", "${2:?--password needs a value}"])
      expect(findEntropySecrets(`db_password = "${v}"`), v).toEqual([]);
  });
  it("I6: a bare $VAR placeholder is one case only; a mixed-case literal with digits is not", () => {
    expect(isPlaceholderValue("$DB_PASSWORD")).toBe(true);
    expect(isPlaceholderValue("$db_password")).toBe(true);
    expect(isPlaceholderValue("$Ecr3tPa55w0rd9xQz")).toBe(false);
  });
  it("I7: authorizationHeader / authKeyValue / authPass / authToken are credential names; author / authentic* are not", () => {
    for (const id of ["authorizationHeader", "authKeyValue", "authPass", "authToken", "AUTHORIZATION"])
      expect(findEntropySecrets(`${id} = "${REAL}"`), id).toHaveLength(1);
    for (const id of ["author", "authority", "authorised", "AUTHORIZED_BY", "authenticated", "authenticationMode"])
      expect(findEntropySecrets(`${id} = "${REAL}"`), id).toEqual([]);
  });
  it("I8: `; ` in a connection string is not a shell list", () => {
    expect(findEntropySecrets('db_password = "Server=db;Database=x; Password=Xy9kLm2QzP4ssW0rd"')).toHaveLength(1);
    expect(findEntropySecrets(`password="$(grep pw /etc/x | cut -d= -f2)"`)).toEqual([]);
  });
  it("I9: a commented-out key WITH a body is still a key", async () => {
    const body = ["MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj", "MgPnL1hVMRUs2ZxLQ7CVJx4yD3nM8EKq4OAw6X4ZbhbEq1d9QwMTNqXcRvTXfTSc"];
    const fs = await scan({
      "deploy/values.yaml": ["tls:", "# -----BEGIN RSA PRIVATE KEY-----", ...body.map((b) => "# " + b), "# -----END RSA PRIVATE KEY-----"].join("\n"),
      "src/main/java/a/K.java": ["// -----BEGIN PRIVATE KEY-----", ...body.map((b) => "// " + b), "// -----END PRIVATE KEY-----"].join("\n"),
    });
    expect(fs.filter((f) => f.ruleId === "secrets-private-key").map((f) => `${f.file}:${f.startLine}:${f.severity}`).sort())
      .toEqual(["deploy/values.yaml:2:critical", "src/main/java/a/K.java:1:critical"]);
  });
  it("M1: a base64 secret starting with / is not a route path", () => {
    expect(findEntropySecrets('api_key = "/k9Xz3QvLmN8pR2sT7uW1yA4bC6dE0fG"')).toHaveLength(1);
    expect(findEntropySecrets('TOKEN_PATH = "/api/v1/auth/service-token"')).toEqual([]);
  });
  it("M2: a $-prefixed literal that is not an expansion is reported at medium", async () => {
    const fs = await scan({ "deploy/a.sh": 'DB_PASSWORD="$Ecr3tPa55w0rd9xQz"\n' });
    expect(fs.map((f) => f.severity)).toEqual(["medium"]);
  });
});

describe("S2: value shapes that are names, not secrets", () => {
  it("route paths, dotted identifiers, UPPER_SNAKE names and file paths are skipped", () => {
    for (const line of [
      'public static final String TOKEN_PATH = "/api/v1/auth/service-token";',
      'public static final String PASSWORD_CHANGE_PATH = "/api/v1/auth/{id}/change-password";',
      'static final String PASSWORD_CHANGED = "iam.portal_auth.password_changed";',
      'public static final String ACTOR_TOKEN_REOBTAINED = "actor.token.reobtained-on-401";',
      'public static final String PRIVATE_KEY_ENV = "BLUEEDGE_PASSWORD_TRANSPORT_PRIVATE_KEY";',
      'secret_file = "config/keys/service-account2.json"',
    ]) expect(findEntropySecrets(line), line).toEqual([]);
  });
  it("still reports real values next to those shapes", () => {
    expect(findEntropySecrets(`public static final String API_KEY = "${REAL}";`)).toHaveLength(1);
    expect(findEntropySecrets(`token = "${REAL}.v2"`)).toHaveLength(1);
  });
  it("secrets.valueAllowPatterns replaces the defaults", async () => {
    const files = { "scanx.yaml": "secrets:\n  valueAllowPatterns: ['^Zx9']\n", "src/a.ts": `const apiKey = "${REAL}";\nconst token = "/api/v1/auth/service-token-9";\n` };
    const fs = await scan(files);
    expect(fs.map((f) => f.startLine)).toEqual([2]);
  });
});

describe("S3: the auth keyword is bounded", () => {
  it("Authority / AUTHORISED are not credential identifiers", () => {
    expect(findEntropySecrets("-- Authority: docs/plans/2026-07-12-parity-upgrade.md")).toEqual([]);
    expect(findEntropySecrets(`authority = "${REAL}"`)).toEqual([]);
    expect(findEntropySecrets(`MANDATE_AUTHORISED = "${REAL}"`)).toEqual([]);
  });
  it("auth, auth_token, authKey, authorization and _authToken still are", () => {
    for (const id of ["auth", "auth_token", "authKey", "authorization", "AUTH_HEADER", "_authToken"])
      expect(findEntropySecrets(`${id} = "${REAL}"`), id).toHaveLength(1);
  });
});

describe("S4: test code is reported at secrets.testSeverity, never dropped", () => {
  const files = {
    "src/test/java/a/JwtServiceTest.java": `private static final String SECRET = "${REAL}";\n`,
    "src/test/java/a/CredentialDeliveryFixture.java": `static final String MINTED_SECRET = "${REAL}";\n`,
    "src/main/java/a/fixtures/SyntheticFixtures.java": `static final String VECTOR_SECRET = "${REAL}";\n`,
    "web/src/app/auth.spec.ts": `const token = "${REAL}";\n`,
    "src/main/java/a/Prod.java": `private static final String SECRET = "${REAL}";\n`,
  };
  it("test dirs, fixtures dirs and test file names are downgraded to low with metadata.testCode", async () => {
    const fs = await scan(files);
    const by = Object.fromEntries(fs.map((f) => [f.file, f]));
    expect(Object.keys(by).sort()).toEqual(Object.keys(files).sort());
    for (const [file, f] of Object.entries(by)) {
      if (file.includes("Prod")) { expect(f.severity).toBe("high"); expect(f.metadata?.testCode).toBeUndefined(); continue; }
      expect(f.severity, file).toBe("low");
      expect(f.metadata?.testCode, file).toBe(true);
    }
  });
  it("the executor's test-file names count when the analyzer is given the matcher (FooIT.java)", async () => {
    const isTestFile = (rel: string) => /IT\.java$/.test(rel);
    const fs = await scan({ "src/main/java/a/LoginIT.java": `String PASSWORD = "${REAL}";\n` }, new SecretsAnalyzer({ isTestFile }));
    expect(fs.map((f) => f.severity)).toEqual(["low"]);
  });
  it("secrets.testSeverity is configurable", async () => {
    const fs = await scan({ "scanx.yaml": "secrets:\n  testSeverity: medium\n", "test/a.ts": `const token = "${REAL}";\n` });
    expect(fs.map((f) => f.severity)).toEqual(["medium"]);
  });
  it("only docs, examples, samples, lockfiles and markdown are still ignored paths", () => {
    for (const p of ["docs/setup.txt", ".env.example", "config.sample.yaml", "package-lock.json", "README.md"]) expect(isIgnorablePath(p), p).toBe(true);
    for (const p of ["src/__tests__/a.ts", "test/fixtures/keys.ts", "src/auth.test.ts"]) expect(isIgnorablePath(p), p).toBe(false);
  });
});

describe("P1: a private key needs a literal key body", () => {
  const body = ["MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj", "MgPnL1hVMRUs2ZxLQ7CVJx4yD3nM8EKq4OAw6X4ZbhbEq1d9QwMTNqXcRvTXfTSc"];
  it("header-only mentions in comments and runtime-built PEMs are not reported", async () => {
    const fs = await scan({
      "src/main/java/a/Cipher.java": [
        "/**",
        " * Reads a PKCS#8 key ({@code -----BEGIN PRIVATE KEY-----}), and derives its public half.",
        " */",
        "class Cipher {",
        "  // -----BEGIN PRIVATE KEY----- is stripped below",
        "  String pem(byte[] der) {",
        '    return "-----BEGIN PRIVATE KEY-----\\n"',
        "        + java.util.Base64.getMimeEncoder().encodeToString(der)",
        '        + "\\n-----END PRIVATE KEY-----\\n";',
        "  }",
        '  String stub() { return "-----BEGIN RSA PRIVATE KEY-----\\nAAAA\\n-----END RSA PRIVATE KEY-----"; }',
        "}",
      ].join("\n"),
    });
    expect(fs.filter((f) => f.ruleId === "secrets-private-key")).toEqual([]);
  });
  it("a PEM file, a config block and a string literal carrying a body are reported", async () => {
    const fs = await scan({
      "deploy/server.key": ["-----BEGIN RSA PRIVATE KEY-----", ...body, "-----END RSA PRIVATE KEY-----"].join("\n"),
      "deploy/values.yaml": ["tls:", "  key: |", "    -----BEGIN PRIVATE KEY-----", ...body.map((b) => "    " + b), "    -----END PRIVATE KEY-----"].join("\n"),
      "src/main/java/a/Keys.java": `String K = "-----BEGIN PRIVATE KEY-----\\n${body[0]}\\n${body[1]}\\n-----END PRIVATE KEY-----";\n`,
      "src/main/java/a/Concat.java": ['String K = "-----BEGIN PRIVATE KEY-----\\n"', `  + "${body[0]}\\n"`, `  + "${body[1]}\\n"`, '  + "-----END PRIVATE KEY-----";'].join("\n"),
    });
    expect(fs.filter((f) => f.ruleId === "secrets-private-key").map((f) => `${f.file}:${f.startLine}:${f.severity}`).sort()).toEqual([
      "deploy/server.key:1:critical", "deploy/values.yaml:3:critical", "src/main/java/a/Concat.java:1:critical", "src/main/java/a/Keys.java:1:critical",
    ]);
  });
  it("a real key in test code is kept at the test severity", async () => {
    const fs = await scan({ "src/test/resources/test.pem": ["-----BEGIN PRIVATE KEY-----", ...body, "-----END PRIVATE KEY-----"].join("\n") });
    expect(fs.map((f) => `${f.ruleId}:${f.severity}`)).toEqual(["secrets-private-key:low"]);
  });
});
