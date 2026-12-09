import { afterAll, describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { closeDb, EMBEDDED_BUSY, migrate, openDb, SCHEMA_VERSION, schemaVersion, withTransaction, type Db } from "@scanx-sec/history";

/**
 * The built-in scan history database (PGlite). These run everywhere: they need
 * no server. One directory for the file, since creating a database takes a
 * few seconds; each test uses its own schema.
 */
const root = mkdtempSync(join(tmpdir(), "scanx-embedded-"));
const dir = join(root, "nested", "history");
let n = 0;
const open = (): Db => openDb({ connection: { embedded: dir }, schema: `t${++n}`, connectTimeoutMs: 5000 });

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("built-in scan history database", { timeout: 120_000 }, () => {
  it("creates its directory on first use, migrates to the current schema, and keeps the data across a reopen", async () => {
    const db = open();
    expect(existsSync(dir)).toBe(false); // nothing is created until a statement runs
    expect(await schemaVersion(db)).toBe(0);
    expect(await migrate(db)).toEqual({ from: 0, to: SCHEMA_VERSION });
    expect(await migrate(db)).toEqual({ from: SCHEMA_VERSION, to: SCHEMA_VERSION });
    await closeDb(db);
    expect(existsSync(`${dir}.lock`)).toBe(false); // released for the next scanx process

    const again = openDb({ connection: { embedded: dir }, schema: db.schema.replace(/"/g, ""), connectTimeoutMs: 5000 });
    expect(await schemaVersion(again)).toBe(SCHEMA_VERSION);
    await closeDb(again);
  });

  it("answers like node-postgres: rowCount for reads and writes, int8 as text, errors with a code", async () => {
    const db = open();
    try {
      await db.pool.query(`CREATE SCHEMA ${db.schema}; CREATE TABLE ${db.schema}.t (id bigserial PRIMARY KEY, v text UNIQUE)`);
      const ins = await db.pool.query(`INSERT INTO ${db.schema}.t (v) VALUES ($1), ($2) RETURNING id`, ["a", "b"]);
      expect(ins.rowCount).toBe(2);
      expect(ins.rows.map((r) => r.id)).toEqual(["1", "2"]);
      expect((await db.pool.query(`UPDATE ${db.schema}.t SET v = v || 'x' WHERE v = $1`, ["a"])).rowCount).toBe(1);
      expect((await db.pool.query(`INSERT INTO ${db.schema}.t (v) VALUES ($1) ON CONFLICT DO NOTHING`, ["b"])).rowCount).toBe(0);
      const count = await db.pool.query(`SELECT count(*) AS c FROM ${db.schema}.t`);
      expect(count.rows[0].c).toBe("2");
      expect(count.rowCount).toBe(1);
      await expect(db.pool.query("SELECT nope")).rejects.toMatchObject({ code: "42703" });
    } finally {
      await closeDb(db);
    }
  });

  it("a transaction holds the single connection: other statements wait, and a failure rolls back", async () => {
    const db = open();
    try {
      await db.pool.query(`CREATE SCHEMA ${db.schema}; CREATE TABLE ${db.schema}.t (v int)`);
      const order: string[] = [];
      const tx = withTransaction(db, async (c) => {
        await c.query(`INSERT INTO ${db.schema}.t VALUES (1)`);
        await new Promise((r) => setTimeout(r, 50));
        order.push("tx");
      });
      const outside = db.pool.query(`SELECT count(*) AS c FROM ${db.schema}.t`).then((r) => { order.push("outside"); return r.rows[0].c; });
      await tx;
      expect(await outside).toBe("1"); // ran after COMMIT, never inside the open transaction
      expect(order).toEqual(["tx", "outside"]);

      await expect(withTransaction(db, async (c) => {
        await c.query(`INSERT INTO ${db.schema}.t VALUES (2)`);
        throw new Error("boom");
      })).rejects.toThrow("boom");
      expect((await db.pool.query(`SELECT count(*) AS c FROM ${db.schema}.t`)).rows[0].c).toBe("1");
    } finally {
      await closeDb(db);
    }
  });

  it("two opens in one process share the database; it stays open until the last one closes", async () => {
    const a = open(), b = open();
    try {
      await a.pool.query(`CREATE SCHEMA ${a.schema}; CREATE TABLE ${a.schema}.t (v int); INSERT INTO ${a.schema}.t VALUES (7)`);
      expect((await b.pool.query(`SELECT v FROM ${a.schema}.t`)).rows).toEqual([{ v: 7 }]);
      await closeDb(a);
      expect(existsSync(`${dir}.lock`)).toBe(true);
      expect((await b.pool.query(`SELECT v FROM ${a.schema}.t`)).rows).toEqual([{ v: 7 }]);
    } finally {
      await closeDb(b);
    }
    expect(existsSync(`${dir}.lock`)).toBe(false);
  });

  it("clears a lock left by a process that no longer runs", async () => {
    writeFileSync(`${dir}.lock`, "2147483646"); // no such pid
    const db = open();
    try {
      expect((await db.pool.query("SELECT 1 AS one")).rows).toEqual([{ one: 1 }]);
    } finally {
      await closeDb(db);
    }
  });

  it("refuses, with a code, a database another live process holds", async () => {
    const other = join(root, "held", "history");
    mkdirSync(join(root, "held"), { recursive: true });
    // The parent of this test process is alive and is not us.
    writeFileSync(`${other}.lock`, String(process.ppid));
    const db = openDb({ connection: { embedded: other }, schema: "x", connectTimeoutMs: 5000 });
    try {
      await expect(db.pool.query("SELECT 1")).rejects.toMatchObject({ code: EMBEDDED_BUSY });
    } finally {
      await closeDb(db);
    }
    expect(existsSync(`${other}.lock`)).toBe(true); // not ours to remove
  });
});
