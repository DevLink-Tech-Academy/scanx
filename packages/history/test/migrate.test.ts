import { expect, it } from "vitest";
import { closeDb, migrate, openDb, SCHEMA_VERSION, schemaVersion } from "@scanx-sec/history";
import { describeDb, freshDb, TEST_DB_URL } from "./pg-harness.js";

describeDb("migrate (PostgreSQL)", () => {
  it("creates every table, and a second run is a no-op", async () => {
    const { db, schemaName, drop } = await freshDb();
    try {
      expect(await migrate(db)).toEqual({ from: 0, to: SCHEMA_VERSION });
      expect(await migrate(db)).toEqual({ from: SCHEMA_VERSION, to: SCHEMA_VERSION });
      const t = await db.pool.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY 1", [schemaName],
      );
      expect(t.rows.map((r) => r.table_name)).toEqual([
        "digest_runs", "finding_metadata", "finding_trace", "findings", "groups", "issues", "projects",
        "scan_analyzers", "scan_metrics", "scan_requests", "scan_warnings", "scans", "schema_migrations", "triage",
      ]);
    } finally {
      await drop();
    }
  });

  it("concurrent migrate calls serialise on the advisory lock", async () => {
    const { db, drop } = await freshDb();
    try {
      const rs = await Promise.all([migrate(db), migrate(db), migrate(db)]);
      expect(rs.filter((r) => r.from === 0)).toHaveLength(1);
      expect(rs.every((r) => r.to === SCHEMA_VERSION)).toBe(true);
    } finally {
      await drop();
    }
  });

  // Needs a second, read-only session: a PostgreSQL server only.
  it.skipIf(!TEST_DB_URL)("an up-to-date schema needs no DDL: a read-only (DML-only) session passes migrate", async () => {
    const { db, schemaName, drop } = await freshDb();
    const ro = openDb({
      connection: { connectionString: `${TEST_DB_URL}${TEST_DB_URL!.includes("?") ? "&" : "?"}options=-c%20default_transaction_read_only%3Don` },
      schema: schemaName, connectTimeoutMs: 5000,
    });
    try {
      await migrate(db);
      expect(await migrate(ro)).toEqual({ from: SCHEMA_VERSION, to: SCHEMA_VERSION });
    } finally {
      await closeDb(ro);
      await drop();
    }
  });

  it("schemaVersion reads 0 without creating anything when the schema does not exist", async () => {
    const { db, schemaName, drop } = await freshDb();
    try {
      expect(await schemaVersion(db)).toBe(0);
      const n = await db.pool.query("SELECT count(*)::int AS n FROM pg_namespace WHERE nspname = $1", [schemaName]);
      expect(n.rows[0].n).toBe(0);
    } finally {
      await drop();
    }
  });

  it("refuses a database whose schema is newer than this build", async () => {
    const { db, drop } = await freshDb();
    try {
      await migrate(db);
      await db.pool.query(`INSERT INTO ${db.schema}.schema_migrations (version) VALUES ($1)`, [SCHEMA_VERSION + 1]);
      await expect(migrate(db)).rejects.toThrow(/newer than this scanx/);
    } finally {
      await drop();
    }
  });
});
