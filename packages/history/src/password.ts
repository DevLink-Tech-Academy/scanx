import type pg from "pg";
import pgpass from "pgpass";
import { parse as parseConnectionString } from "pg-connection-string";
import type { ServerConnection } from "./settings.js";

/** The connection fields pg hands a password function (and pgpass matches on). */
export interface PgPasswordParams { host?: string; port?: number | string; database?: string; user?: string }

/**
 * The password pg itself would use when the config carries none: PGPASSWORD
 * (set but empty disables the pgpass file, as in pg/pgpass), else the pgpass
 * file (PGPASSFILE, else ~/.pgpass or %APPDATA%\postgresql\pgpass.conf), else
 * undefined. Supplied as pg's `password` function so pg never takes its
 * deprecated built-in pgpass path (and its DeprecationWarning).
 *
 * Like pg, it reads PGPASSWORD / PGPASSFILE from `process.env` — never the
 * env record a caller passes around: in the worker parent, a PGPASSWORD that
 * only `--env-file` sets does not apply here (put SCANX_DB_URL's password in
 * the URL, or set PGPASSWORD / PGPASSFILE in the process environment).
 */
export async function resolvePgPassword(params: PgPasswordParams): Promise<string | undefined> {
  if (Object.prototype.hasOwnProperty.call(process.env, "PGPASSWORD")) return process.env.PGPASSWORD || undefined;
  return new Promise((resolve) => pgpass(params, (pass) => resolve(pass)));
}

// @types/pg types the function as `() => string | Promise<string>`; pg itself
// passes the connection parameters and takes undefined as "no password".
const passwordFn = resolvePgPassword as unknown as pg.ClientConfig["password"];

/**
 * The pg Client/Pool config for a history connection. A URL with a password
 * is passed as is (its password wins); otherwise the URL is expanded the way
 * pg expands it (`Object.assign(config, parse(url))`, which would overwrite a
 * `password` beside `connectionString`) and the password comes from
 * resolvePgPassword.
 */
export function pgConfig(connection: ServerConnection): pg.ClientConfig {
  if (!("connectionString" in connection)) return { ...connection, password: passwordFn };
  let parsed: ReturnType<typeof parseConnectionString>;
  try {
    parsed = parseConnectionString(connection.connectionString);
  } catch {
    return { ...connection }; // pg reports the bad URL at connect time, as before
  }
  if (parsed.password) return { ...connection };
  const { password: _none, ...rest } = parsed;
  return { ...(rest as pg.ClientConfig), password: passwordFn };
}
