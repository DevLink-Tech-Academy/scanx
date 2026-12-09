import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { DEFAULT_HISTORY, type HistoryConfig } from "@scanx-sec/core";
import { parse as parseConnectionString } from "pg-connection-string";

/** A PostgreSQL server: an explicit URL, or a host / port / database. */
export type ServerConnection = { connectionString: string } | { host: string; port: number; database: string };

/**
 * Resolved scan-history settings. `connection` is one of:
 * - `{ embedded }`: the built-in database in that directory (the default: no
 *   server, no credentials, nothing to set up);
 * - an explicit URL (`SCANX_DB_URL` / `history.dbUrl`);
 * - a host / port / database (`history.host` / `port` / `database`), where
 *   `pg` supplies the user from `PGUSER` and pgConfig (at connect time) the
 *   password from `PGPASSWORD` / pgpass, so no credential is ever stored in
 *   scanx settings or config defaults.
 */
export interface HistorySettings {
  connection: ServerConnection | { embedded: string };
  /** True when SCANX_DB_URL / history.dbUrl supplied the connection (failures warn louder). */
  explicit: boolean;
  /** Password-free description for messages. */
  describe: string;
  schema: string;
  connectTimeoutMs: number;
  project?: string;
  repoId?: string;
  mainBranch?: string;
}

const DISABLED = new Set(["off", "false", "0", "no"]);

/** True when the settings name the built-in database (one process at a time; no queue, no worker). */
export function isEmbedded(settings: Pick<HistorySettings, "connection">): boolean {
  return "embedded" in settings.connection;
}

/** Where the built-in database lives: `SCANX_HISTORY_PATH`, else `history.path`, else `~/.scanx/history`. */
export function embeddedHistoryDir(cfg: Pick<HistoryConfig, "path">, env: Record<string, string | undefined>): string {
  const raw = env.SCANX_HISTORY_PATH?.trim() || cfg.path || join("~", ".scanx", "history");
  return resolve(raw === "~" || /^~[\\/]/.test(raw) ? join(homedir(), raw.slice(1)) : raw);
}

/**
 * Null only when history is off (`history.enabled: false`, or
 * `SCANX_HISTORY=off|false|0|no`). Otherwise, in this order:
 * 1. `SCANX_DB_URL` / `history.dbUrl`: that PostgreSQL server;
 * 2. `history.host` / `port` / `database` in scanx.yaml: that PostgreSQL
 *    server (the unset ones from `PGHOST` / `PGPORT` / `PGDATABASE`, else the
 *    local defaults);
 * 3. nothing configured: the built-in database (see embeddedHistoryDir).
 * PostgreSQL's own `PG*` variables alone never select a server: they are
 * often set for other tools.
 */
export function resolveHistorySettings(
  cfg: HistoryConfig, env: Record<string, string | undefined>,
): HistorySettings | null {
  if (cfg.enabled === false) return null;
  const toggle = env.SCANX_HISTORY?.trim().toLowerCase();
  if (toggle !== undefined && DISABLED.has(toggle)) return null;
  const url = env.SCANX_DB_URL?.trim() || cfg.dbUrl;
  quoteSchema(cfg.schema);
  const repoId = env.SCANX_REPO_ID?.trim() || cfg.repoId;
  const common = {
    schema: cfg.schema,
    connectTimeoutMs: cfg.connectTimeoutMs,
    ...(cfg.project ? { project: cfg.project } : {}),
    ...(repoId ? { repoId } : {}),
    ...(cfg.mainBranch ? { mainBranch: cfg.mainBranch } : {}),
  };
  if (url) return { connection: { connectionString: url }, explicit: true, describe: describeUrl(url), ...common };
  if (cfg.host === undefined && cfg.port === undefined && cfg.database === undefined) {
    const dir = embeddedHistoryDir(cfg, env);
    return { connection: { embedded: dir }, explicit: false, describe: `the built-in database at ${dir}`, ...common };
  }
  // scanx.yaml wins; else PostgreSQL's own PGHOST / PGPORT / PGDATABASE; else the local default.
  const host = cfg.host ?? (env.PGHOST?.trim() || DEFAULT_HISTORY.host);
  const port = cfg.port ?? envPort(env.PGPORT) ?? DEFAULT_HISTORY.port;
  const database = cfg.database ?? (env.PGDATABASE?.trim() || DEFAULT_HISTORY.database);
  return {
    connection: { host, port, database },
    explicit: false,
    describe: `${host}:${port}/${database}`,
    ...common,
  };
}

/** PGPORT as a port number, or undefined when unset or not a valid port. */
function envPort(v: string | undefined): number | undefined {
  const n = /^\d+$/.test(v?.trim() ?? "") ? Number(v!.trim()) : Number.NaN;
  return n >= 1 && n <= 65535 ? n : undefined;
}

/**
 * A connection URL for messages, rebuilt from the fields `pg` itself parses —
 * never the raw text, so a password in any position (userinfo, `?password=`)
 * cannot appear: `postgres://user:***@host:port/db`.
 */
export function describeUrl(url: string): string {
  const scheme = /^(postgres(?:ql)?):/i.exec(url)?.[1]?.toLowerCase() ?? "postgres";
  try {
    const p = parseConnectionString(url);
    const user = p.user ? `${p.user}:***@` : "";
    return `${scheme}://${user}${p.host ?? "localhost"}${p.port ? `:${p.port}` : ""}/${p.database ?? ""}`;
  } catch {
    return "the configured database URL";
  }
}

/**
 * Masks passwords in free text (error messages): `scheme://user:password@host`
 * → `scheme://user:***@host` (the password runs to the LAST `@` before the
 * host, so `@`, `:` or `%40` inside it are masked whole), and `password=…` in
 * a query string or keyword connection string (quoted or not).
 */
export function maskUrl(text: string): string {
  return text
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)\S*@(?=[^\s@/]+(?:[/\s?]|$))/gi, "$1***@")
    .replace(/(\bpassword=)(?:'[^']*'|"[^"]*"|[^&\s]+)/gi, "$1***");
}

const SCHEMA_NAME = /^[a-z_][a-z0-9_]*$/;

/** Validates a schema name and returns it as a quoted SQL identifier. */
export function quoteSchema(schema: string): string {
  if (!SCHEMA_NAME.test(schema)) throw new Error(`invalid history schema name '${schema}'`);
  return `"${schema}"`;
}
