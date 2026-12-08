import { withTransaction, type Db } from "./db.js";
import { MIGRATIONS } from "./migrations.js";

export const SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1]!.version;

export class HistorySchemaTooNewError extends Error {}

/** PostgreSQL error codes for "no such schema / table": the schema is simply not created yet. */
const MISSING = new Set(["3F000", "42P01"]);

/** The applied schema version, read without any DDL; 0 when the schema or its tables do not exist yet. */
export async function schemaVersion(db: Db): Promise<number> {
  try {
    const r = await db.pool.query(`SELECT coalesce(max(version), 0) AS v FROM ${db.schema}.schema_migrations`);
    return Number(r.rows[0].v);
  } catch (err) {
    if (MISSING.has((err as { code?: string }).code ?? "")) return 0;
    throw err;
  }
}

/**
 * Brings the schema up to SCHEMA_VERSION. An up-to-date schema costs one
 * SELECT and no DDL, so a least-privileged (DML-only) role can record and read
 * once `scanx history migrate` has been run by a privileged one. Otherwise the
 * migrations run in one transaction, serialised across processes (parallel CI
 * jobs) by a transaction-scoped advisory lock. A database already at a newer
 * version is refused rather than written with a stale model.
 */
export async function migrate(db: Db): Promise<{ from: number; to: number }> {
  const current = await schemaVersion(db);
  if (current > SCHEMA_VERSION) {
    throw new HistorySchemaTooNewError(
      `history database schema v${current} is newer than this scanx (v${SCHEMA_VERSION}); upgrade scanx`,
    );
  }
  if (current === SCHEMA_VERSION) return { from: current, to: SCHEMA_VERSION };
  return withTransaction(db, async (c) => {
    await c.query("SELECT pg_advisory_xact_lock(hashtext('scanx-history-migrate'))");
    await c.query(`CREATE SCHEMA IF NOT EXISTS ${db.schema}`);
    await c.query(
      `CREATE TABLE IF NOT EXISTS ${db.schema}.schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`,
    );
    const r = await c.query(`SELECT coalesce(max(version), 0) AS v FROM ${db.schema}.schema_migrations`);
    const from = Number(r.rows[0].v);
    if (from > SCHEMA_VERSION) {
      throw new HistorySchemaTooNewError(
        `history database schema v${from} is newer than this scanx (v${SCHEMA_VERSION}); upgrade scanx`,
      );
    }
    for (const m of MIGRATIONS) {
      if (m.version <= from) continue;
      await c.query(m.sql(db.schema));
      await c.query(`INSERT INTO ${db.schema}.schema_migrations (version) VALUES ($1)`, [m.version]);
    }
    return { from, to: SCHEMA_VERSION };
  });
}
