import { closeSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import type pg from "pg";
import type { PGlite } from "@electric-sql/pglite";

/**
 * The built-in scan-history database: PostgreSQL compiled to WebAssembly
 * (PGlite), running inside this process and stored in one directory. It is
 * what scan history uses when no PostgreSQL server is configured, so a scan
 * can be recorded with no setup at all.
 *
 * It presents the small part of `pg.Pool` the history code uses (`query`,
 * `connect` → `query` / `release`, `end`), so every statement is the same SQL
 * that runs against a real server.
 *
 * Two limits follow from "inside this process":
 * - ONE connection. Statements are serialised, and a client checked out with
 *   `connect()` (a transaction) holds the database until it is released.
 * - ONE process. A lock file beside the directory keeps a second scanx
 *   process out while this one has it open; that process waits briefly, then
 *   fails with {@link EMBEDDED_BUSY}. The scan queue and its worker, which
 *   are several processes by design, need a PostgreSQL server instead.
 */

/** `code` of the error thrown when another scanx process holds the built-in database. */
export const EMBEDDED_BUSY = "SCANX_HISTORY_BUSY";

/** How long a second process waits for the first to finish before giving up. */
const LOCK_WAIT_MS = 15_000;
const LOCK_POLL_MS = 100;

/** int8 (count(*), bigserial ids) as text, as node-postgres returns it. */
const INT8_OID = 20;

interface QueryResult { rows: Record<string, unknown>[]; rowCount: number; command: string }

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM: the process exists but belongs to someone else.
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** Takes `<dir>.lock` (holding this pid), clearing one left by a process that no longer runs. */
async function acquireLock(lockPath: string): Promise<void> {
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      const fd = openSync(lockPath, "wx");
      writeSync(fd, String(process.pid));
      closeSync(fd);
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
    let holder = Number.NaN;
    try { holder = Number(readFileSync(lockPath, "utf8").trim()); } catch { /* just released: retry */ }
    if (Number.isInteger(holder) && holder > 0 && holder !== process.pid && !pidAlive(holder)) {
      try { unlinkSync(lockPath); } catch { /* another process cleared it first */ }
      continue;
    }
    if (Date.now() >= deadline) {
      throw Object.assign(new Error(`another scanx process${Number.isInteger(holder) ? ` (pid ${holder})` : ""} is using the built-in scan history database`), { code: EMBEDDED_BUSY });
    }
    await new Promise((r) => setTimeout(r, LOCK_POLL_MS));
  }
}

function toResult(r: { rows: unknown[]; affectedRows?: number; command?: string } | undefined): QueryResult {
  const rows = (r?.rows ?? []) as Record<string, unknown>[];
  // node-postgres: the number of rows a statement returned or changed.
  return { rows, rowCount: rows.length > 0 ? rows.length : (r?.affectedRows ?? 0), command: r?.command ?? "" };
}

class EmbeddedClient {
  private released = false;
  constructor(private readonly db: PGlite, private readonly done: () => void) {}
  async query(text: string, params?: unknown[]): Promise<QueryResult> {
    if (this.released) throw new Error("the client was already released");
    return run(this.db, text, params);
  }
  release(): void {
    if (this.released) return;
    this.released = true;
    this.done();
  }
  on(): this { return this; }
  removeAllListeners(): this { return this; }
}

/** One statement with parameters (extended protocol), or a parameterless script of one or more statements. */
async function run(db: PGlite, text: string, params?: unknown[]): Promise<QueryResult> {
  if (params && params.length > 0) return toResult(await db.query(text, params));
  const results = await db.exec(text);
  return toResult(results[results.length - 1]);
}

/** The one open database of a directory in this process, shared by every pool opened on it. */
class Engine {
  refs = 0;
  private opening: Promise<PGlite> | null = null;
  private db: PGlite | null = null;
  /** The tail of the statement queue: the single connection's mutex. */
  private tail: Promise<void> = Promise.resolve();
  private readonly lockPath: string;
  private locked = false;
  private readonly onExit = (): void => this.unlock();

  constructor(private readonly dir: string) {
    this.lockPath = `${dir}.lock`;
  }

  private open(): Promise<PGlite> {
    this.opening ??= (async () => {
      mkdirSync(dirname(this.dir), { recursive: true });
      await acquireLock(this.lockPath);
      this.locked = true;
      process.once("exit", this.onExit);
      try {
        const { PGlite: Database } = await import("@electric-sql/pglite");
        const db = new Database(this.dir, { parsers: { [INT8_OID]: (v: string) => v } });
        await db.waitReady;
        this.db = db;
        return db;
      } catch (err) {
        this.unlock();
        this.opening = null;
        throw err;
      }
    })();
    return this.opening;
  }

  private unlock(): void {
    if (!this.locked) return;
    this.locked = false;
    process.removeListener("exit", this.onExit);
    try { unlinkSync(this.lockPath); } catch { /* already gone */ }
  }

  /** Runs `fn` when every earlier statement and checked-out client is done. */
  exclusive<T>(fn: (db: PGlite) => Promise<T>): Promise<T> {
    const result = this.tail.then(async () => fn(await this.open()));
    this.tail = result.then(() => {}, () => {});
    return result;
  }

  /** The connection, held until the returned client is released. */
  async checkout(): Promise<EmbeddedClient> {
    let free!: () => void;
    const held = new Promise<void>((r) => { free = r; });
    const before = this.tail;
    this.tail = before.then(() => held);
    await before;
    try {
      return new EmbeddedClient(await this.open(), free);
    } catch (err) {
      free();
      throw err;
    }
  }

  async close(): Promise<void> {
    await this.tail;
    const db = this.db;
    this.db = null;
    this.opening = null;
    try {
      if (db) await db.close();
    } finally {
      this.unlock();
    }
  }
}

const engines = new Map<string, Engine>();

class EmbeddedPool {
  private engine: Engine | null;

  constructor(private readonly dir: string) {
    let engine = engines.get(dir);
    if (!engine) engines.set(dir, engine = new Engine(dir));
    engine.refs++;
    this.engine = engine;
  }

  private use(): Engine {
    if (!this.engine) throw new Error("the scan history database was already closed");
    return this.engine;
  }

  query(text: string, params?: unknown[]): Promise<QueryResult> {
    return this.use().exclusive((db) => run(db, text, params));
  }

  connect(): Promise<EmbeddedClient> {
    return this.use().checkout();
  }

  /** Closes the database when this was the last pool open on it. */
  async end(): Promise<void> {
    const engine = this.engine;
    this.engine = null;
    if (!engine || --engine.refs > 0) return;
    engines.delete(this.dir);
    await engine.close();
  }

  on(): this { return this; }
}

/** The built-in database at `dir`, opened on first use, as the `pg.Pool` the history code expects. */
export function embeddedPool(dir: string): pg.Pool {
  return new EmbeddedPool(dir) as unknown as pg.Pool;
}
