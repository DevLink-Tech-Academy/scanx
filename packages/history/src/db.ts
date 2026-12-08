import pg from "pg";
import { embeddedPool } from "./embedded.js";
import { pgConfig } from "./password.js";
import { quoteSchema, type HistorySettings } from "./settings.js";

/** A connection pool plus the (validated, quoted) schema every statement is qualified with. */
export interface Db {
  pool: pg.Pool;
  schema: string;
}

export type DbSettings = Pick<HistorySettings, "connection" | "schema" | "connectTimeoutMs">;

export function openDb(settings: DbSettings): Db {
  if ("embedded" in settings.connection) return { pool: embeddedPool(settings.connection.embedded), schema: quoteSchema(settings.schema) };
  const pool = new pg.Pool({ ...pgConfig(settings.connection), connectionTimeoutMillis: settings.connectTimeoutMs, max: 4 });
  // An idle client's error (server restart) must not crash the scan process.
  pool.on("error", () => {});
  return { pool, schema: quoteSchema(settings.schema) };
}

export async function closeDb(db: Db): Promise<void> {
  await db.pool.end();
}

/**
 * BEGIN … COMMIT, ROLLBACK on any error, and the client is always released —
 * after an error with `release(err)`, so a possibly broken connection is
 * discarded instead of going back to the pool.
 */
export async function withTransaction<T>(db: Db, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const c = await db.pool.connect();
  let out: T;
  try {
    await c.query("BEGIN");
    out = await fn(c);
    await c.query("COMMIT");
  } catch (err) {
    await c.query("ROLLBACK").catch(() => {});
    c.release(err instanceof Error ? err : new Error(String(err)));
    throw err;
  }
  c.release();
  return out;
}
