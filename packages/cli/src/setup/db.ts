import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import type pg from "pg";
import { closeDb, maskUrl, migrate, openDb, quoteSchema } from "@scanx-sec/history";
import { ROLES_SQL } from "./roles-sql.js";

/** The least-privilege login roles of docs/operations/scanx-roles.sql. */
export interface RoleNames { worker: string; ci: string; submit: string; triage: string }
export type RoleKey = keyof RoleNames;
export const DEFAULT_ROLES: Readonly<RoleNames> = Object.freeze({
  worker: "scanx_worker", ci: "scanx_ci", submit: "scanx_submit", triage: "scanx_triage",
});
export const ROLE_KEYS: readonly RoleKey[] = Object.freeze(["worker", "ci", "submit", "triage"] as RoleKey[]);

/** SCRAM iteration count PostgreSQL itself uses by default (scram_iterations). */
const SCRAM_ITERATIONS = 4096;
/** Bytes of randomness in a generated password (base64url: 4 chars per 3 bytes). */
const PASSWORD_BYTES = 24;

const ROLE_NAME = /^[a-z_][a-z0-9_]{0,62}$/;
const quoteRole = (name: string) => {
  if (!ROLE_NAME.test(name)) throw new Error(`invalid role name '${name}' (lowercase letters, digits and _ only)`);
  return `"${name}"`;
};

export function generatePassword(): string {
  return randomBytes(PASSWORD_BYTES).toString("base64url");
}

/**
 * The SCRAM-SHA-256 verifier PostgreSQL stores for `password` (what psql's
 * \password sends): `ALTER ROLE … PASSWORD '<verifier>'` sets the password
 * without the plaintext ever reaching the server or its statement log.
 */
export function scramVerifier(password: string, salt: Buffer = randomBytes(16), iterations = SCRAM_ITERATIONS): string {
  // No SASLprep: the wizard only sets printable-ASCII passwords, for which it is the identity.
  if (!/^[\x21-\x7e]+$/.test(password)) throw new Error("role passwords must be printable ASCII without spaces");
  const salted = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  const clientKey = createHmac("sha256", salted).update("Client Key").digest();
  const storedKey = createHash("sha256").update(clientKey).digest("base64");
  const serverKey = createHmac("sha256", salted).update("Server Key").digest("base64");
  return `SCRAM-SHA-256$${iterations}:${salt.toString("base64")}$${storedKey}:${serverKey}`;
}

/**
 * The statements that bring the roles up to date: CREATE ROLE for the missing
 * ones, the documented grants (schema and role names substituted, quoted), and
 * a verifier-only password for each role in `passwords`.
 */
export function rolesStatements(
  schema: string, names: RoleNames, passwords: Partial<Record<RoleKey, string>>, existing: ReadonlySet<string>,
): string[] {
  let qs: string;
  try {
    qs = quoteSchema(schema);
  } catch {
    throw new Error(`invalid history schema name '${schema}' (lowercase letters, digits and _ only)`);
  }
  const quoted = Object.fromEntries(ROLE_KEYS.map((k) => [k, quoteRole(names[k])])) as Record<RoleKey, string>;
  const grants = ROLES_SQL.split(/\r?\n/).filter((l) => !l.trim().startsWith("--")).join("\n")
    .replace(/\bSCHEMA scanx\b|\bscanx\.|\bscanx_(ci|worker|submit|triage)\b/g, (m, role: RoleKey | undefined) => {
      if (role) return quoted[role];
      return m.startsWith("SCHEMA") ? `SCHEMA ${qs}` : `${qs}.`;
    })
    .split(";").map((s) => s.trim()).filter(Boolean);
  const create = ROLE_KEYS.filter((k) => !existing.has(names[k])).map((k) => `CREATE ROLE ${quoted[k]} LOGIN`);
  const pw = ROLE_KEYS.filter((k) => passwords[k]).map((k) => `ALTER ROLE ${quoted[k]} WITH LOGIN PASSWORD '${scramVerifier(passwords[k]!)}'`);
  return [...create, ...grants, ...pw];
}

export interface DbParts { host: string; port: number; database: string; user: string; password: string }

/** `postgres://user:password@host:port/database`, credentials percent-encoded. */
export function workerDbUrl(p: DbParts): string {
  const host = p.host.includes(":") && !p.host.startsWith("[") ? `[${p.host}]` : p.host;
  const e = encodeURIComponent;
  return `postgres://${e(p.user)}:${e(p.password)}@${host}:${p.port}/${e(p.database)}`;
}

/** The parts of a postgres URL (for re-running setup), or null when it is not one. */
export function parseDbUrl(url: string): DbParts | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (!/^postgres(ql)?:$/.test(u.protocol)) return null;
  const d = decodeURIComponent;
  try {
    return {
      host: u.hostname.replace(/^\[(.*)\]$/, "$1"), port: u.port ? Number(u.port) : 5432,
      database: d(u.pathname.replace(/^\//, "")) || "postgres", user: d(u.username), password: d(u.password),
    };
  } catch {
    return null;
  }
}

export interface SetupRolesOptions {
  /** The schema owner's connection (used once, never stored). */
  ownerUrl: string;
  schema: string;
  names: RoleNames;
  /** New passwords (only these roles get one). */
  passwords: Partial<Record<RoleKey, string>>;
  connectTimeoutMs: number;
  /** Tests only: runs inside the transaction before COMMIT. */
  beforeCommit?: (c: pg.PoolClient) => Promise<void>;
}

/**
 * `scanx history migrate`, then — in ONE transaction, so a failure leaves no
 * half-made role — the missing roles, the documented grants and the new
 * passwords. Error messages never carry a password.
 */
export async function setupRoles(o: SetupRolesOptions): Promise<{ created: string[]; schemaVersion: number }> {
  const db = openDb({ connection: { connectionString: o.ownerUrl }, schema: o.schema, connectTimeoutMs: o.connectTimeoutMs });
  try {
    const m = await migrate(db);
    const c = await db.pool.connect();
    try {
      await c.query("BEGIN");
      const have = await c.query("SELECT rolname FROM pg_roles WHERE rolname = ANY($1)", [ROLE_KEYS.map((k) => o.names[k])]);
      const existing = new Set<string>(have.rows.map((r: { rolname: string }) => r.rolname));
      for (const s of rolesStatements(o.schema, o.names, o.passwords, existing)) await c.query(s);
      await o.beforeCommit?.(c);
      await c.query("COMMIT");
      c.release();
      return { created: ROLE_KEYS.map((k) => o.names[k]).filter((n) => !existing.has(n)), schemaVersion: m.to };
    } catch (err) {
      await c.query("ROLLBACK").catch(() => {});
      c.release(err instanceof Error ? err : new Error(String(err)));
      throw err;
    }
  } catch (err) {
    // pg may quote the failing statement; a verifier is not the password, but keep messages short and URL-free.
    throw new Error(maskUrl((err as Error)?.message ?? String(err)).replace(/SCRAM-SHA-256\$[^'\s]+/g, "***"));
  } finally {
    await closeDb(db).catch(() => {});
  }
}
