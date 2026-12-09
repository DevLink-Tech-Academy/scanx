import { describe, expect, it } from "vitest";
import { DEFAULT_HISTORY, type HistoryConfig } from "@scanx-sec/core";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { embeddedHistoryDir, isEmbedded, maskUrl, quoteSchema, resolveHistorySettings } from "@scanx-sec/history";

// What loadConfig returns for an empty scanx.yaml: nothing about history configured.
const unset: HistoryConfig = { schema: DEFAULT_HISTORY.schema, connectTimeoutMs: DEFAULT_HISTORY.connectTimeoutMs };
// A scanx.yaml that names a PostgreSQL server by one of host / port / database (here the default host).
const base: HistoryConfig = { ...unset, host: DEFAULT_HISTORY.host };

describe("resolveHistorySettings", () => {
  it("a named server takes its unset host / port / database from PGHOST / PGPORT / PGDATABASE", () => {
    const s = resolveHistorySettings({ ...unset, database: "scans" }, { PGHOST: "db.internal", PGPORT: "6543", PGDATABASE: "ignored", PGPASSWORD: "SECRETPW" });
    expect(s).toMatchObject({
      explicit: false, connection: { host: "db.internal", port: 6543, database: "scans" }, describe: "db.internal:6543/scans",
    });
    expect(JSON.stringify(s)).not.toContain("SECRETPW");
  });
  it("history.host / port / database set in scanx.yaml win over PG* env", () => {
    const s = resolveHistorySettings({ ...base, host: "cfg-host", port: 7000, database: "cfgdb" },
      { PGHOST: "env-host", PGPORT: "6543", PGDATABASE: "envdb" });
    expect(s?.connection).toEqual({ host: "cfg-host", port: 7000, database: "cfgdb" });
    expect(resolveHistorySettings({ ...unset, port: 7000 }, { PGHOST: "env-host", PGPORT: "6543" })?.connection)
      .toEqual({ host: "env-host", port: 7000, database: "postgres" });
  });
  it("ignores an invalid PGPORT", () => {
    expect(resolveHistorySettings(base, { PGPORT: "abc" })?.connection).toMatchObject({ port: 5432 });
  });
  it("a named server with no URL uses the local defaults for the rest (credentials left to pg / PG* env)", () => {
    const s = resolveHistorySettings(base, {});
    expect(s).toMatchObject({
      explicit: false,
      connection: { host: "localhost", port: 5432, database: "postgres" },
      describe: "localhost:5432/postgres",
      schema: "scanx",
      connectTimeoutMs: 5000,
    });
    expect(JSON.stringify(s)).not.toMatch(/password|user/i);
  });
  it("with nothing configured uses the built-in database in ~/.scanx/history: no server, no credentials", () => {
    const s = resolveHistorySettings(unset, {})!;
    const dir = join(homedir(), ".scanx", "history");
    expect(s).toMatchObject({ explicit: false, connection: { embedded: dir }, schema: "scanx" });
    expect(s.describe).toBe(`the built-in database at ${dir}`);
    expect(isEmbedded(s)).toBe(true);
    expect(isEmbedded(resolveHistorySettings(unset, { SCANX_HISTORY: "on" })!)).toBe(true);
    expect(isEmbedded(resolveHistorySettings({ ...unset, enabled: true }, {})!)).toBe(true);
    // PostgreSQL's own variables are often set for other tools: alone they never select a server.
    expect(isEmbedded(resolveHistorySettings(unset, { PGHOST: "db.internal", PGUSER: "u", PGPASSWORD: "p" })!)).toBe(true);
  });
  it("history.path and SCANX_HISTORY_PATH move the built-in database (the variable wins; ~ is the home directory)", () => {
    expect(embeddedHistoryDir({ path: "~/scans/db" }, {})).toBe(join(homedir(), "scans", "db"));
    expect(embeddedHistoryDir({ path: "data/hist" }, {})).toBe(resolve("data/hist"));
    expect(embeddedHistoryDir({ path: "~/scans/db" }, { SCANX_HISTORY_PATH: "elsewhere" })).toBe(resolve("elsewhere"));
    expect(resolveHistorySettings({ ...unset, path: "data/hist" }, {})!.connection).toEqual({ embedded: resolve("data/hist") });
  });
  it("a URL or a named server is a PostgreSQL server, not the built-in database", () => {
    expect(resolveHistorySettings(unset, { SCANX_DB_URL: "postgres://a:b@h/x" })).toMatchObject({ explicit: true, connection: { connectionString: "postgres://a:b@h/x" } });
    expect(resolveHistorySettings({ ...unset, dbUrl: "postgres://a:b@h/x" }, {})).toMatchObject({ explicit: true });
    for (const named of [{ host: "h" }, { port: 5433 }, { database: "d" }])
      expect(isEmbedded(resolveHistorySettings({ ...unset, ...named }, {})!)).toBe(false);
  });
  it("history.enabled: false and SCANX_HISTORY=off win over a configured database", () => {
    expect(resolveHistorySettings({ ...unset, enabled: false }, { SCANX_DB_URL: "postgres://a:b@h/x", SCANX_HISTORY: "on" })).toBeNull();
    expect(resolveHistorySettings(base, { SCANX_DB_URL: "postgres://a:b@h/x", SCANX_HISTORY: "off" })).toBeNull();
  });
  it("is null when disabled by config or by SCANX_HISTORY", () => {
    expect(resolveHistorySettings({ ...base, enabled: false }, {})).toBeNull();
    for (const off of ["off", "false", "0", "no", "OFF"]) expect(resolveHistorySettings(base, { SCANX_HISTORY: off })).toBeNull();
    expect(resolveHistorySettings(base, { SCANX_HISTORY: "on" })).not.toBeNull();
  });
  it("uses the config URL, and SCANX_DB_URL overrides it (explicit, masked description)", () => {
    const fromCfg = resolveHistorySettings({ ...base, dbUrl: "postgres://a:b@h/x" }, {});
    expect(fromCfg).toMatchObject({ explicit: true, connection: { connectionString: "postgres://a:b@h/x" }, describe: "postgres://a:***@h/x" });
    expect(resolveHistorySettings({ ...base, dbUrl: "postgres://a:b@h/x" }, { SCANX_DB_URL: "postgres://c:d@h/y" })?.connection)
      .toEqual({ connectionString: "postgres://c:d@h/y" });
  });
  it("SCANX_REPO_ID overrides history.repoId; project and mainBranch pass through", () => {
    const s = resolveHistorySettings({ ...base, repoId: "1", project: "acme/shop", mainBranch: "trunk" }, { SCANX_REPO_ID: "99" });
    expect(s).toMatchObject({ repoId: "99", project: "acme/shop", mainBranch: "trunk" });
  });
  it("rejects an unsafe schema name", () => {
    expect(() => resolveHistorySettings({ ...base, schema: "x; drop" }, {})).toThrow(/schema/);
  });
});

describe("connection description never echoes a password", () => {
  it.each([
    ["postgres:///x?user=postgres&password=SECRETPW&host=127.0.0.1&port=1"],
    ["postgres://u:SECRETPW@db.example:6543/app?sslmode=require"],
    ["postgresql://u:SECRETPW@h/db?password=SECRETPW"],
  ])("%s", (url) => {
    const s = resolveHistorySettings(base, { SCANX_DB_URL: url })!;
    expect(s.describe).not.toContain("SECRETPW");
    expect(s.describe).toMatch(/^postgres(ql)?:\/\//);
  });
  it("describes host, port, database and user from the parsed URL", () => {
    expect(resolveHistorySettings(base, { SCANX_DB_URL: "postgres://ci:pw@db.example:6543/app" })!.describe)
      .toBe("postgres://ci:***@db.example:6543/app");
  });
});

describe("maskUrl", () => {
  it("masks password= in a query string or a keyword connection string", () => {
    expect(maskUrl("postgres:///x?user=u&password=SECRETPW&host=h")).toBe("postgres:///x?user=u&password=***&host=h");
    expect(maskUrl("host=h password=SECRETPW dbname=d")).toBe("host=h password=*** dbname=d");
    expect(maskUrl("password='quoted secret' user=u")).toBe("password=*** user=u");
  });
  it("masks the password, including special characters, everywhere in a message", () => {
    expect(maskUrl("connect postgres://postgres:p%40ss:w0rd@localhost:5432/db failed"))
      .toBe("connect postgres://postgres:***@localhost:5432/db failed");
    expect(maskUrl("a postgresql://u:x@h/a and postgres://v:y@h/b")).toBe("a postgresql://u:***@h/a and postgres://v:***@h/b");
    expect(maskUrl("postgres://localhost/db")).toBe("postgres://localhost/db");
    expect(maskUrl("postgres://u@localhost/db")).toBe("postgres://u@localhost/db");
  });
});

describe("quoteSchema", () => {
  it("quotes a valid identifier and rejects anything else", () => {
    expect(quoteSchema("scanx_test_1")).toBe("\"scanx_test_1\"");
    expect(() => quoteSchema("x; drop table y")).toThrow(/schema/);
    expect(() => quoteSchema("Upper")).toThrow(/schema/);
  });
});
