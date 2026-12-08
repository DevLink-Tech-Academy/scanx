import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { ROLES_SQL } from "../src/setup/roles-sql.js";
import {
  DEFAULT_ROLES, generatePassword, parseDbUrl, rolesStatements, scramVerifier, setupRoles, workerDbUrl,
} from "../src/setup/db.js";

const lf = (s: string) => s.replace(/\r\n/g, "\n");

describe("roles SQL", () => {
  it("the embedded copy is exactly docs/operations/scanx-roles.sql (the CLI ships without docs/)", () => {
    const doc = readFileSync(fileURLToPath(new URL("../../../docs/operations/scanx-roles.sql", import.meta.url)), "utf8");
    expect(lf(ROLES_SQL)).toBe(lf(doc));
  });
});

describe("scramVerifier", () => {
  it("is PostgreSQL's SCRAM-SHA-256 verifier format, computed per RFC 5802 / 7677", () => {
    const salt = Buffer.from("0123456789abcdef");
    const v = scramVerifier("pencil", salt, 4096);
    const salted = pbkdf2Sync("pencil", salt, 4096, 32, "sha256");
    const clientKey = createHmac("sha256", salted).update("Client Key").digest();
    const stored = createHash("sha256").update(clientKey).digest("base64");
    const server = createHmac("sha256", salted).update("Server Key").digest("base64");
    expect(v).toBe(`SCRAM-SHA-256$4096:${salt.toString("base64")}$${stored}:${server}`);
  });

  it("uses a fresh salt each time", () => {
    expect(scramVerifier("same")).not.toBe(scramVerifier("same"));
  });
});

describe("rolesStatements", () => {
  const names = { worker: "scanx_worker", ci: "scanx_ci", submit: "scanx_submit", triage: "scanx_triage" };

  it("creates missing roles, grants on the chosen schema, and sets passwords as verifiers only", () => {
    const sql = rolesStatements("history_x", names, { worker: "Pw-Worker-1", ci: "Pw-Ci-2" }, new Set(["scanx_ci"])).join("\n");
    expect(sql).toContain('CREATE ROLE "scanx_worker" LOGIN');
    expect(sql).not.toContain('CREATE ROLE "scanx_ci"');
    expect(sql).toContain('GRANT USAGE ON SCHEMA "history_x" TO "scanx_ci", "scanx_worker", "scanx_submit", "scanx_triage"');
    expect(sql).toContain('ON "history_x".scan_requests');
    expect(sql).not.toMatch(/\bscanx\./);
    expect(sql).toMatch(/ALTER ROLE "scanx_worker" WITH LOGIN PASSWORD 'SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+'/);
    expect(sql).not.toContain("Pw-Worker-1");
    expect(sql).not.toContain("Pw-Ci-2");
    expect(sql).not.toMatch(/ALTER ROLE "scanx_submit"/);
  });

  it("renames roles consistently (custom names) and refuses unsafe identifiers", () => {
    const sql = rolesStatements("scanx", { ...names, triage: "sx_triage_t1" }, {}, new Set()).join("\n");
    expect(sql).toContain('GRANT SELECT, INSERT, UPDATE ON "scanx".triage TO "sx_triage_t1"');
    expect(sql).not.toMatch(/\bscanx_triage\b/);
    expect(() => rolesStatements("scanx", { ...names, ci: 'x"; DROP ROLE postgres; --' }, {}, new Set())).toThrow(/role name/);
    expect(() => rolesStatements("Bad-Schema", names, {}, new Set())).toThrow(/schema/);
  });
});

describe("database URLs", () => {
  it("percent-encodes credentials and parses them back", () => {
    const url = workerDbUrl({ host: "db.internal", port: 5432, database: "scanx_history", user: "scanx_worker", password: "p@ss:/w?rd#1" });
    expect(url).toBe("postgres://scanx_worker:p%40ss%3A%2Fw%3Frd%231@db.internal:5432/scanx_history");
    expect(parseDbUrl(url)).toEqual({ host: "db.internal", port: 5432, database: "scanx_history", user: "scanx_worker", password: "p@ss:/w?rd#1" });
    expect(workerDbUrl({ host: "::1", port: 5432, database: "d", user: "u", password: "p" })).toBe("postgres://u:p@[::1]:5432/d");
    expect(parseDbUrl("not a url")).toBeNull();
  });

  it("generated passwords are long and URL-safe", () => {
    const p = generatePassword();
    expect(p).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(generatePassword()).not.toBe(p);
  });
});

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

describeDb("setupRoles (real PostgreSQL; test-suffixed roles and schema, dropped afterwards)", { timeout: 60_000 }, () => {
  it("migrates, creates the roles in one transaction, and the worker logs in with its password", async () => {
    const tag = `${process.pid}_${randomBytes(3).toString("hex")}`;
    const schema = `scanx_setup_${tag}`;
    const names = { worker: `sxw_${tag}`, ci: `sxc_${tag}`, submit: `sxs_${tag}`, triage: `sxt_${tag}` };
    const admin = new pg.Client({ connectionString: TEST_DB_URL });
    await admin.connect();
    const base = parseDbUrl(TEST_DB_URL!)!;
    try {
      // A failure inside the transaction leaves no role behind.
      await expect(setupRoles({ ownerUrl: TEST_DB_URL!, schema, names, passwords: { worker: "x-worker-pass" }, connectTimeoutMs: 5000,
        beforeCommit: async () => { throw new Error("injected failure"); } })).rejects.toThrow(/injected failure/);
      const left = await admin.query("SELECT count(*)::int AS n FROM pg_roles WHERE rolname = ANY($1)", [Object.values(names)]);
      expect(left.rows[0].n).toBe(0);

      const passwords = { worker: generatePassword(), ci: generatePassword() };
      const r = await setupRoles({ ownerUrl: TEST_DB_URL!, schema, names, passwords, connectTimeoutMs: 5000 });
      expect(r.created.sort()).toEqual(Object.values(names).sort());
      expect(r.schemaVersion).toBeGreaterThanOrEqual(4);

      const worker = new pg.Client({ connectionString: workerDbUrl({ ...base, user: names.worker, password: passwords.worker }) });
      await worker.connect();
      try {
        expect((await worker.query(`SELECT max(version)::int AS v FROM "${schema}".schema_migrations`)).rows[0].v).toBeGreaterThanOrEqual(4);
        expect((await worker.query(`SELECT count(*)::int AS n FROM "${schema}".scan_requests`)).rows[0].n).toBe(0);
        await expect(worker.query(`DELETE FROM "${schema}".scans`)).rejects.toThrow(/permission denied/);
      } finally {
        await worker.end();
      }
      // The submit role got no password (NOLOGIN would be wrong too: it has LOGIN but no password, so it cannot log in).
      const noPw = await admin.query("SELECT rolpassword IS NULL AS none FROM pg_authid WHERE rolname = $1", [names.submit]).catch(() => null);
      if (noPw) expect(noPw.rows[0].none).toBe(true);

      // Re-run: nothing to create, grants re-applied, no error.
      const again = await setupRoles({ ownerUrl: TEST_DB_URL!, schema, names, passwords: {}, connectTimeoutMs: 5000 });
      expect(again.created).toEqual([]);
    } finally {
      await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      for (const r of Object.values(names)) {
        await admin.query(`DROP OWNED BY "${r}"`).catch(() => {});
        await admin.query(`DROP ROLE IF EXISTS "${r}"`).catch(() => {});
      }
      await admin.end();
    }
  });
});

it("DEFAULT_ROLES are the documented names", () => {
  expect(DEFAULT_ROLES).toEqual({ worker: "scanx_worker", ci: "scanx_ci", submit: "scanx_submit", triage: "scanx_triage" });
});
