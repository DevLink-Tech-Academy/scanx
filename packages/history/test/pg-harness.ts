import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe } from "vitest";
import { closeDb, openDb, type Db } from "@scanx-sec/history";

/**
 * PostgreSQL integration tests run only when SCANX_TEST_DB_URL is set (typed
 * in the shell, never saved). Each test gets its own throwaway schema, dropped
 * afterwards, so a real database's data is never touched.
 */
export const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
/**
 * `SCANX_TEST_DB=embedded` runs the same tests on the built-in database
 * instead (one throwaway directory per test process), with no server at all.
 * Tests that hand SCANX_TEST_DB_URL to a child process still need the URL.
 */
export const TEST_EMBEDDED_DIR = !TEST_DB_URL && process.env.SCANX_TEST_DB === "embedded"
  ? join(tmpdir(), `scanx-embedded-test-${process.pid}`, "history")
  : undefined;

let noted = false;
export const describeDb: typeof describe = TEST_DB_URL || TEST_EMBEDDED_DIR
  ? describe
  : ((...args: Parameters<typeof describe>) => {
      if (!noted) {
        noted = true;
        console.log("history integration tests skipped: set SCANX_TEST_DB_URL");
      }
      return describe.skip(...args);
    }) as typeof describe;

export function testSettings(schema: string) {
  return {
    connection: TEST_EMBEDDED_DIR ? { embedded: TEST_EMBEDDED_DIR } : { connectionString: TEST_DB_URL! },
    explicit: true,
    describe: "test database",
    schema,
    connectTimeoutMs: 5000,
  };
}

export async function freshDb(): Promise<{ db: Db; schemaName: string; drop: () => Promise<void> }> {
  const schemaName = `scanx_t_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
  const db = openDb(testSettings(schemaName));
  return {
    db,
    schemaName,
    drop: async () => {
      try {
        await db.pool.query(`DROP SCHEMA IF EXISTS ${db.schema} CASCADE`);
      } finally {
        await closeDb(db);
      }
    },
  };
}
