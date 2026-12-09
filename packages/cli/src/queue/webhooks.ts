import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { ScanxConfig } from "@scanx-sec/core";
import { maskUrl, queueCounts, submitRequest, type Db, type NewRequest } from "@scanx-sec/history";
import { maskSecrets, normalizeRepoUrl, repoRefusal } from "./repo-url.js";
import { workerSecrets } from "./worker.js";

/**
 * Push webhooks feeding the scan queue (`scanx worker --listen`):
 * `POST /hooks/github` (HMAC-SHA256 over the raw body with
 * SCANX_GITHUB_WEBHOOK_SECRET), `POST /hooks/azdo` (basic auth with
 * SCANX_AZDO_HOOK_USER / _PASSWORD) and `GET /healthz`. Credentials are
 * compared in constant time; responses never echo the payload.
 */

export interface WebhookOptions {
  config: ScanxConfig;
  env: Record<string, string | undefined>;
  port: number;
  log: (line: string) => void;
  /** The queue; defaults to `submitRequest` / `queueCounts` on `db`. */
  db?: Db;
  submit?: (r: NewRequest) => Promise<{ id: number; duplicate: boolean }>;
  health?: () => Promise<{ db: boolean; queued: number }>;
  /** Jobs running in this worker. */
  running: () => number;
}

const ZERO_SHA = /^0+$/;
const SHA = /^[0-9a-f]{40,64}$/i;

class HttpError extends Error {
  constructor(readonly status: number, message: string, readonly headers: Record<string, string> = {}) { super(message); }
}

function send(res: ServerResponse, status: number, body?: unknown, headers: Record<string, string> = {}): void {
  if (body === undefined) {
    res.writeHead(status, headers).end();
    return;
  }
  res.writeHead(status, { "content-type": "application/json", ...headers }).end(JSON.stringify(body));
}

/** The raw body, refused with 413 past `limit` bytes (by Content-Length up front, or while streaming). */
function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"] ?? "0");
    if (declared > limit) {
      reject(new HttpError(413, "payload too large"));
      req.resume();
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on("data", (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > limit) {
        done = true;
        reject(new HttpError(413, "payload too large"));
        req.resume();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => { if (!done) { done = true; resolve(Buffer.concat(chunks)); } });
    req.on("error", (e) => { if (!done) { done = true; reject(e); } });
  });
}

/** Constant-time equality of two strings of any lengths (compares their SHA-256 digests). */
function safeEqual(a: string | Buffer, b: string | Buffer): boolean {
  const h = (x: string | Buffer) => createHash("sha256").update(x).digest();
  return timingSafeEqual(h(a), h(b));
}

function parseJson(body: Buffer): Record<string, unknown> {
  try {
    const v = JSON.parse(body.toString("utf8")) as unknown;
    if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, unknown>;
  } catch { /* below */ }
  throw new HttpError(400, "invalid JSON payload");
}

const str = (v: unknown) => (typeof v === "string" ? v : undefined);
const obj = (v: unknown) => (v && typeof v === "object" ? (v as Record<string, unknown>) : {});

const LOOPBACK = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

/**
 * `GET /healthz`: queue and worker details for loopback callers (local
 * monitoring) only; anyone else learns just whether the worker is healthy.
 */
export function healthBody(
  remoteAddress: string | undefined, h: { db: boolean; queued: number }, running: number,
): Record<string, unknown> {
  return remoteAddress && LOOPBACK.has(remoteAddress) ? { ok: h.db, db: h.db, running, queued: h.queued } : { ok: h.db };
}

export async function startWebhookServer(o: WebhookOptions): Promise<{ port: number; close(): Promise<void> }> {
  const { config, env } = o;
  // Every line (including a failed request's error) is masked like the worker's own log.
  const secrets = workerSecrets(env);
  const log = (line: string) => o.log(maskUrl(maskSecrets(line, secrets)));
  const submit = o.submit ?? ((r: NewRequest) => submitRequest(o.db!, r));
  const health = o.health ?? (async () => {
    try {
      const c = await queueCounts(o.db!);
      return { db: true, queued: c.queued };
    } catch {
      return { db: false, queued: 0 };
    }
  });
  const warned = new Set<string>();
  const warnOnce = (key: string, line: string) => {
    if (warned.has(key)) return;
    warned.add(key);
    log(line);
  };

  /** Queues one pushed commit unless its repo is not allowlisted (or is denylisted). */
  const enqueue = async (repo: string | undefined, sha: string, ref: string, requestedBy: string, source: NewRequest["source"]) => {
    const n = normalizeRepoUrl(repo ?? "");
    if ("error" in n || repoRefusal(n.url, config.queue)) return null;
    const r = await submit({
      repoUrl: n.url, ref: sha, requestedBy, emailTo: null, source, dedupeKey: `${n.url}@${sha}`, maxAttempts: config.queue.maxAttempts,
      // The branch that was pushed: the scan is recorded under it, whatever else the commit heads by then.
      branch: ref.slice("refs/heads/".length),
    });
    log(`scanx worker: ${source} ${n.url.replace(/^https:\/\//, "")}@${sha.slice(0, 12)} ${r.duplicate ? "already queued as" : "queued"} #${r.id}`);
    return r;
  };

  const github = async (req: IncomingMessage, res: ServerResponse) => {
    const secret = env.SCANX_GITHUB_WEBHOOK_SECRET;
    if (!secret) {
      warnOnce("gh", "scanx worker: /hooks/github refused: SCANX_GITHUB_WEBHOOK_SECRET is not set");
      throw new HttpError(503, "webhook not configured");
    }
    const body = await readBody(req, config.queue.maxBodyBytes);
    const sig = String(req.headers["x-hub-signature-256"] ?? "");
    const expected = `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
    if (!sig.startsWith("sha256=") || !safeEqual(sig, expected)) throw new HttpError(401, "bad signature");
    const event = String(req.headers["x-github-event"] ?? "");
    if (event === "ping") return send(res, 200, { ok: true });
    if (event !== "push") return send(res, 204);
    const p = parseJson(body);
    const after = str(p.after) ?? "";
    if (p.deleted === true || ZERO_SHA.test(after)) return send(res, 202, { ignored: "branch deletion" });
    if (!str(p.ref)?.startsWith("refs/heads/")) return send(res, 202, { ignored: "not a branch push" });
    if (!SHA.test(after)) throw new HttpError(400, "push without a head commit");
    const repo = obj(p.repository);
    const by = str(obj(p.pusher).name) ?? str(obj(p.sender).login) ?? "github";
    const r = await enqueue(str(repo.clone_url) ?? str(repo.html_url), after, str(p.ref)!, by, "github-webhook");
    if (!r) return send(res, 202, { ignored: "repository not allowed" });
    return send(res, 202, { queued: [r.id], ...(r.duplicate ? { duplicate: true } : {}) });
  };

  const azdo = async (req: IncomingMessage, res: ServerResponse) => {
    const user = env.SCANX_AZDO_HOOK_USER;
    const pass = env.SCANX_AZDO_HOOK_PASSWORD;
    if (!user || !pass) {
      warnOnce("az", "scanx worker: /hooks/azdo refused: SCANX_AZDO_HOOK_USER / SCANX_AZDO_HOOK_PASSWORD are not set");
      throw new HttpError(503, "webhook not configured");
    }
    const auth = String(req.headers.authorization ?? "");
    const m = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(auth);
    const given = m ? Buffer.from(m[1]!, "base64") : Buffer.alloc(0);
    // Checked before the body is read: an unauthenticated client cannot make the server buffer anything.
    if (!m || !safeEqual(given, Buffer.from(`${user}:${pass}`, "utf8"))) {
      throw new HttpError(401, "bad credentials", { "www-authenticate": 'Basic realm="scanx"' });
    }
    const p = parseJson(await readBody(req, config.queue.maxBodyBytes));
    if (p.eventType !== "git.push") return send(res, 204);
    const resource = obj(p.resource);
    const repo = str(obj(resource.repository).remoteUrl);
    const by = str(obj(resource.pushedBy).uniqueName) ?? str(obj(resource.pushedBy).displayName) ?? "azure-devops";
    const updates = Array.isArray(resource.refUpdates) ? resource.refUpdates.map(obj) : [];
    const ids: number[] = [];
    let duplicate = false;
    let disallowed = false;
    for (const u of updates) {
      const sha = str(u.newObjectId) ?? "";
      if (!str(u.name)?.startsWith("refs/heads/") || ZERO_SHA.test(sha) || !SHA.test(sha)) continue;
      const r = await enqueue(repo, sha, str(u.name)!, by, "azdo-webhook");
      if (!r) { disallowed = true; break; }
      ids.push(r.id);
      duplicate ||= r.duplicate;
    }
    if (disallowed) return send(res, 202, { ignored: "repository not allowed" });
    if (ids.length === 0) return send(res, 202, { ignored: "no branch updates" });
    return send(res, 202, { queued: ids, ...(duplicate ? { duplicate: true } : {}) });
  };

  const server = createServer((req, res) => {
    const path = (req.url ?? "/").split("?")[0];
    const handle = async () => {
      if (path === "/healthz") {
        if (req.method !== "GET") throw new HttpError(405, "method not allowed");
        const h = await health();
        return send(res, h.db ? 200 : 503, healthBody(req.socket.remoteAddress, h, o.running()));
      }
      if (path === "/hooks/github" || path === "/hooks/azdo") {
        if (req.method !== "POST") throw new HttpError(405, "method not allowed", { allow: "POST" });
        return path === "/hooks/github" ? github(req, res) : azdo(req, res);
      }
      throw new HttpError(404, "not found");
    };
    handle().catch((err: unknown) => {
      if (err instanceof HttpError) {
        if (err.status === 413) res.setHeader("connection", "close");
        send(res, err.status, { error: err.message }, err.headers);
        return;
      }
      log(`scanx worker: webhook ${path} failed: ${(err as Error)?.message ?? String(err)}`);
      if (!res.headersSent) send(res, 500, { error: "internal error" });
    });
  });
  server.maxConnections = config.queue.maxConnections;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(o.port, config.queue.listenHost, () => { server.off("error", reject); resolve(); });
  });
  const port = (server.address() as AddressInfo).port;
  log(`scanx worker: webhooks listening on ${config.queue.listenHost}:${port}`);
  return {
    port,
    close: () => new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    }),
  };
}
