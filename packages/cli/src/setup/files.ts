import { randomBytes } from "node:crypto";
import { chmodSync, chownSync, closeSync, fsyncSync, mkdirSync, openSync, renameSync, rmSync, writeSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { Document, isMap, isScalar, parseDocument } from "yaml";

/** Runs a program with an argv (never a shell); rejects when it fails. */
export type Exec = (cmd: string, args: string[]) => Promise<{ stdout: string; stderr: string }>;

const KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;
const LINE_KEY = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/;

/**
 * One `KEY=VALUE` line that the worker's parser (`parseEnvFile`), systemd's
 * EnvironmentFile and docker compose's env_file all read back as exactly
 * `value`: single quotes (literal everywhere); double quotes only for a value
 * holding a single quote and nothing any of them would interpret. Errors name
 * the key, never the value.
 */
function envLine(key: string, value: string): string {
  if (!KEY.test(key)) throw new Error(`env file: '${key}' is not a valid variable name`);
  if (/[\r\n\0]/.test(value)) throw new Error(`env file: the value of ${key} contains a line break or NUL character`);
  if (!value.includes("'")) return `${key}='${value}'`;
  if (!/["\\$`]/.test(value)) return `${key}="${value}"`;
  throw new Error(`env file: the value of ${key} mixes a single quote with ", \\, $ or \` — choose another value`);
}

/**
 * The env file with `values` set: lines of an existing file (comments, other
 * variables) are kept, our variables replaced where they stand, new ones
 * appended; a `null` value removes the variable.
 */
export function serializeEnv(existing: string | null, values: Record<string, string | null>): string {
  const lines = existing === null || existing.trim() === ""
    ? ["# scanx worker secrets, written by `scanx setup`. Keep this file private (it is read by the worker service only)."]
    : existing.replace(/^\uFEFF/, "").replace(/\r?\n$/, "").split(/\r?\n/);
  const todo = new Map(Object.entries(values).filter((e): e is [string, string] => e[1] !== null).map(([k, v]) => [k, envLine(k, v)] as const));
  const out = lines.map((l) => {
    const k = LINE_KEY.exec(l)?.[1];
    if (k === undefined || !todo.has(k)) return l;
    const line = todo.get(k)!;
    todo.delete(k);
    return line;
  }).filter((l, i, all) => {
    // A variable written twice in the old file: only its first (now replaced) line stays; removed ones go.
    const k = LINE_KEY.exec(l)?.[1];
    if (k === undefined || !(k in values)) return true;
    return values[k] !== null && all.findIndex((x) => LINE_KEY.exec(x)?.[1] === k) === i;
  });
  return [...out, ...todo.values()].join("\n") + "\n";
}

const tempName = (path: string) => join(dirname(path), `.${basename(path)}.${process.pid}-${randomBytes(4).toString("hex")}.tmp`);

/** Writes and fsyncs `text` into an existing (empty) file. */
function fill(file: string, text: string): void {
  const fd = openSync(file, "r+");
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** A temp file beside `path` holding `text` (created with `mode`), fsynced. */
function writeTemp(path: string, text: string, mode: number): string {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = tempName(path);
  closeSync(openSync(tmp, "wx", mode));
  try {
    fill(tmp, text);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
  return tmp;
}

/** Writes the whole file or nothing: a temp file in the same directory, renamed over `path`. */
export function writeFileAtomic(path: string, text: string, mode = 0o644): void {
  const tmp = writeTemp(path, text, mode);
  try {
    renameSync(tmp, path);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

export interface SecureFileOptions {
  platform: NodeJS.Platform;
  /** The service account that must read the file (POSIX owner when run as root; Windows ACL). */
  account?: string;
  isRoot: boolean;
  exec: Exec;
  /** Tests only. */
  chown?: (path: string, uid: number, gid: number) => void;
}

/** Well-known SIDs (locale-independent names): BUILTIN\Administrators and LocalSystem. */
const ADMINISTRATORS = "*S-1-5-32-544";
const SYSTEM = "*S-1-5-18";

/**
 * The secrets file, private before it gets its final name: POSIX mode 0600
 * (owned by the service account when run as root); on Windows an ACL without
 * inheritance granting only the account (read), Administrators and SYSTEM.
 * The temp file is made private while still EMPTY (Windows ignores the mode:
 * a new file inherits the directory's ACL), and only then gets the secrets.
 * On any failure nothing is left behind (an existing file is untouched).
 */
export async function writeEnvFile(path: string, text: string, o: SecureFileOptions): Promise<void> {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = tempName(path);
  closeSync(openSync(tmp, "wx", 0o600));
  try {
    if (o.platform === "win32") {
      await o.exec("icacls", [tmp, "/inheritance:r", "/grant:r", ...(o.account ? [`${o.account}:(R)`] : []), `${ADMINISTRATORS}:(F)`, `${SYSTEM}:(F)`]);
    } else {
      chmodSync(tmp, 0o600);
      if (o.isRoot && o.account) {
        const id = async (flag: string) => {
          const v = (await o.exec("id", [flag, o.account!])).stdout.trim();
          if (!/^\d+$/.test(v)) throw new Error(`cannot resolve the service account '${o.account}'`);
          return Number(v);
        };
        const uid = await id("-u");
        const gid = await id("-g");
        (o.chown ?? chownSync)(tmp, uid, gid);
      }
    }
    fill(tmp, text);
    renameSync(tmp, path);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

/**
 * scanx.yaml with `patch` applied (dotted keys; `undefined` removes a key).
 * Everything else in the file — unknown keys, comments, order — is kept.
 */
export function mergeScanxYaml(existing: string | null, patch: Record<string, unknown>): string {
  const doc = existing && existing.trim() !== "" ? parseDocument(existing) : new Document({});
  if (doc.errors.length > 0) throw new Error(`scanx.yaml does not parse: ${doc.errors[0]!.message}`);
  if (!isMap(doc.contents)) throw new Error("scanx.yaml must be a mapping of keys");
  for (const [key, value] of Object.entries(patch)) {
    const path = key.split(".");
    // A block present but empty (`queue:` with only comments, `email: ~`) is a null value, not a map.
    let missing = false;
    for (let i = 1; i < path.length; i++) {
      const v = doc.getIn(path.slice(0, i), true);
      if (v === undefined || v === null || (isScalar(v) && (v.value === null || v.value === undefined))) {
        if (value === undefined) { missing = true; break; }
        doc.setIn(path.slice(0, i), doc.createNode({}));
      }
    }
    if (value === undefined) {
      if (!missing) doc.deleteIn(path);
    } else doc.setIn(path, doc.createNode(value, { flow: Array.isArray(value) && value.every((v) => typeof v !== "object") }));
  }
  // Emptied blocks (e.g. queue: after removing its only key) are dropped.
  for (const key of new Set(Object.keys(patch).map((k) => k.split(".")[0]!))) {
    const block = doc.get(key);
    if (isMap(block) && block.items.length === 0) doc.delete(key);
  }
  return doc.toString({ lineWidth: 0 });
}
