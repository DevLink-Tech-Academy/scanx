import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { request } from "node:http";
import { connect } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfig } from "@scanx-sec/core";
import { closeDb, listRequests, migrate, openDb, type NewRequest } from "@scanx-sec/history";
import { healthBody, startWebhookServer } from "../src/queue/webhooks.js";

const fixture = (n: string) => readFileSync(fileURLToPath(new URL(`./fixtures/webhooks/${n}`, import.meta.url)), "utf8");
const SECRET = "whsec_test_0123456789";
const sign = (body: string, secret = SECRET) => `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
const basic = (u: string, p: string) => `Basic ${Buffer.from(`${u}:${p}`).toString("base64")}`;

function config(extra: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), "scanx-hook-"));
  writeFileSync(join(dir, "scanx.yaml"), [
    "queue:", "  allowedRepos: ['https://github.com/acme/*', 'https://dev.azure.com/fabrikam/**']",
    ...(extra.some((l) => l.startsWith("maxBodyBytes")) ? [] : ["  maxBodyBytes: 65536"]),
    ...extra.map((l) => `  ${l}`),
  ].join("\n"));
  return loadConfig(dir);
}

const env = { SCANX_GITHUB_WEBHOOK_SECRET: SECRET, SCANX_AZDO_HOOK_USER: "hookuser", SCANX_AZDO_HOOK_PASSWORD: "hook-pass-123" };

let close: (() => Promise<void>) | null = null;
afterEach(async () => { await close?.(); close = null; });

async function server(o: { env?: Record<string, string | undefined>; cfg?: ReturnType<typeof config> } = {}) {
  const queued: NewRequest[] = [];
  const logs: string[] = [];
  const s = await startWebhookServer({
    config: o.cfg ?? config(), env: o.env ?? env, port: 0, log: (l) => logs.push(l),
    submit: async (r) => { queued.push(r); return { id: queued.length, duplicate: false }; },
    health: async () => ({ db: true, queued: 7 }),
    running: () => 1,
  });
  close = s.close;
  const url = `http://127.0.0.1:${s.port}`;
  const post = (path: string, body: string, headers: Record<string, string>) =>
    fetch(`${url}${path}`, { method: "POST", body, headers: { "content-type": "application/json", ...headers } });
  return { url, post, queued, logs };
}

describe("webhook intake: GitHub", () => {
  it("a validly signed push queues its head commit", async () => {
    const { post, queued } = await server();
    const body = fixture("github-push.json");
    const r = await post("/hooks/github", body, { "x-github-event": "push", "x-hub-signature-256": sign(body) });
    expect(r.status).toBe(202);
    expect(await r.json()).toEqual({ queued: [1] });
    expect(queued).toEqual([{
      repoUrl: "https://github.com/acme/app", ref: "0d1a26e67d8f5eaf1f6ba5c57fc3c7d91ac0fd1c", requestedBy: "ada", emailTo: null,
      source: "github-webhook", dedupeKey: "https://github.com/acme/app@0d1a26e67d8f5eaf1f6ba5c57fc3c7d91ac0fd1c", maxAttempts: 3,
      branch: "develop",
    }]);
  });

  it("a bad or missing signature is 401 and queues nothing; the response never echoes the payload", async () => {
    const { post, queued } = await server();
    const body = fixture("github-push.json");
    const bad = await post("/hooks/github", body, { "x-github-event": "push", "x-hub-signature-256": sign(body, "wrong") });
    expect(bad.status).toBe(401);
    expect(await bad.text()).not.toContain("acme");
    const tampered = await post("/hooks/github", body.replace("develop", "main"), { "x-github-event": "push", "x-hub-signature-256": sign(body) });
    expect(tampered.status).toBe(401);
    expect((await post("/hooks/github", body, { "x-github-event": "push" })).status).toBe(401);
    expect((await post("/hooks/github", body, { "x-github-event": "push", "x-hub-signature-256": "sha256=abc" })).status).toBe(401);
    expect((await post("/hooks/github", body, { "x-github-event": "push", "x-hub-signature-256": `sha1=${"0".repeat(40)}` })).status).toBe(401);
    expect(queued).toEqual([]);
  });

  it("without SCANX_GITHUB_WEBHOOK_SECRET the endpoint is 503 (logged once)", async () => {
    const { post, logs } = await server({ env: { ...env, SCANX_GITHUB_WEBHOOK_SECRET: undefined } });
    const body = fixture("github-push.json");
    expect((await post("/hooks/github", body, { "x-github-event": "push", "x-hub-signature-256": sign(body) })).status).toBe(503);
    expect((await post("/hooks/github", body, { "x-github-event": "push", "x-hub-signature-256": sign(body) })).status).toBe(503);
    expect(logs.filter((l) => l.includes("SCANX_GITHUB_WEBHOOK_SECRET"))).toHaveLength(1);
  });

  it("ping is 200, other events 204, a branch deletion and a non-allowlisted repo are ignored (202)", async () => {
    const { post, queued } = await server();
    const ping = fixture("github-ping.json");
    expect((await post("/hooks/github", ping, { "x-github-event": "ping", "x-hub-signature-256": sign(ping) })).status).toBe(200);
    expect((await post("/hooks/github", ping, { "x-github-event": "issues", "x-hub-signature-256": sign(ping) })).status).toBe(204);
    const del = fixture("github-delete.json");
    const d = await post("/hooks/github", del, { "x-github-event": "push", "x-hub-signature-256": sign(del) });
    expect(d.status).toBe(202);
    expect(await d.json()).toEqual({ ignored: "branch deletion" });
    const other = fixture("github-push.json").replace(/acme\/app/g, "evil/app");
    const o = await post("/hooks/github", other, { "x-github-event": "push", "x-hub-signature-256": sign(other) });
    expect(o.status).toBe(202);
    expect(await o.json()).toEqual({ ignored: "repository not allowed" });
    const tag = fixture("github-push.json").replace("refs/heads/develop", "refs/tags/v1");
    expect(await (await post("/hooks/github", tag, { "x-github-event": "push", "x-hub-signature-256": sign(tag) })).json())
      .toEqual({ ignored: "not a branch push" });
    expect(queued).toEqual([]);
  });

  it("an oversized body is 413 and a signed non-JSON body is 400", async () => {
    const { post, queued, url } = await server({ cfg: config(["maxBodyBytes: 1024"]) });
    const big = JSON.stringify({ pad: "x".repeat(5000) });
    const r = await post("/hooks/github", big, { "x-github-event": "push", "x-hub-signature-256": sign(big) });
    expect(r.status).toBe(413);
    // Chunked (no Content-Length): cut off while streaming.
    const port = Number(new URL(url).port);
    const chunked = await new Promise<number>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, path: "/hooks/github", method: "POST",
        headers: { "x-github-event": "push", "x-hub-signature-256": sign(big), "transfer-encoding": "chunked" } }, (res) => { res.resume(); resolve(res.statusCode ?? 0); });
      req.on("error", reject);
      for (let i = 0; i < 5; i++) req.write("x".repeat(1000));
      req.end();
    });
    expect(chunked).toBe(413);
    const junk = "not json";
    expect((await post("/hooks/github", junk, { "x-github-event": "push", "x-hub-signature-256": sign(junk) })).status).toBe(400);
    expect(queued).toEqual([]);
  });

  it("unknown paths are 404 and GET on a hook is 405", async () => {
    const { url } = await server();
    expect((await fetch(`${url}/nope`)).status).toBe(404);
    expect((await fetch(`${url}/hooks/github`)).status).toBe(405);
  });
});

describe("webhook intake: Azure DevOps", () => {
  it("git.push with good basic auth queues each updated branch's new commit (not deletions)", async () => {
    const { post, queued } = await server();
    const r = await post("/hooks/azdo", fixture("azdo-push.json"), { authorization: basic("hookuser", "hook-pass-123") });
    expect(r.status).toBe(202);
    expect(await r.json()).toEqual({ queued: [1, 2] });
    const url = "https://dev.azure.com/fabrikam/Fabrikam-Fiber-Git/_git/Fabrikam-Fiber-Git";
    expect(queued.map((q) => [q.repoUrl, q.ref, q.requestedBy, q.source, q.dedupeKey])).toEqual([
      [url, "33b55f7cb7e7e245323987634f960cf4a6e6bc74", "ada@example.test", "azdo-webhook", `${url}@33b55f7cb7e7e245323987634f960cf4a6e6bc74`],
      [url, "44c66f8dc8f8f356434098745f071df5b7f7cd85", "ada@example.test", "azdo-webhook", `${url}@44c66f8dc8f8f356434098745f071df5b7f7cd85`],
    ]);
    expect(queued.map((q) => q.branch)).toEqual(["main", "release/1.0"]);
  });

  it("wrong or missing credentials are 401; missing server credentials 503; other events 204", async () => {
    const { post, queued } = await server();
    const body = fixture("azdo-push.json");
    const bad = await post("/hooks/azdo", body, { authorization: basic("hookuser", "wrong") });
    expect(bad.status).toBe(401);
    expect(bad.headers.get("www-authenticate")).toMatch(/Basic/);
    expect((await post("/hooks/azdo", body, {})).status).toBe(401);
    expect((await post("/hooks/azdo", body, { authorization: "Bearer x" })).status).toBe(401);
    expect(queued).toEqual([]);
    expect((await post("/hooks/azdo", body.replace("git.push", "build.complete"), { authorization: basic("hookuser", "hook-pass-123") })).status).toBe(204);
    await close?.();
    const noCreds = await server({ env: { SCANX_GITHUB_WEBHOOK_SECRET: SECRET } });
    expect((await noCreds.post("/hooks/azdo", body, { authorization: basic("hookuser", "hook-pass-123") })).status).toBe(503);
  });
});

describe("webhook intake: failures", () => {
  it("a failing queue is a 500 whose log line has every secret and database password masked", async () => {
    const logs: string[] = [];
    const s = await startWebhookServer({
      config: config(), env: { ...env, SCANX_DB_URL: "postgres://w:db-pw-999@db.internal/scanx" }, port: 0, log: (l) => logs.push(l),
      submit: async () => { throw new Error(`connect to postgres://w:db-pw-999@db.internal/scanx failed (${SECRET} hook-pass-123)`); },
      health: async () => ({ db: true, queued: 0 }), running: () => 0,
    });
    close = s.close;
    const body = fixture("github-push.json");
    const r = await fetch(`http://127.0.0.1:${s.port}/hooks/github`, {
      method: "POST", body, headers: { "x-github-event": "push", "x-hub-signature-256": sign(body) },
    });
    expect(r.status).toBe(500);
    const text = logs.join("\n");
    expect(text).toMatch(/webhook \/hooks\/github failed/);
    for (const s of ["db-pw-999", SECRET, "hook-pass-123"]) expect(text).not.toContain(s);
  });
});

describe("webhook intake: connection limit", () => {
  it("refuses connections beyond queue.maxConnections", async () => {
    const s = await startWebhookServer({
      config: config(["maxConnections: 1"]), env, port: 0, log: () => {},
      submit: async () => ({ id: 1, duplicate: false }), health: async () => ({ db: true, queued: 0 }), running: () => 0,
    });
    close = s.close;
    const first = connect(s.port, "127.0.0.1");
    await new Promise<void>((r) => first.once("connect", () => r()));
    await new Promise((r) => setTimeout(r, 100));
    const second = connect(s.port, "127.0.0.1");
    const closed = await new Promise<boolean>((resolve) => {
      second.once("close", () => resolve(true));
      second.once("error", () => resolve(true));
      setTimeout(() => resolve(false), 3000);
    });
    first.destroy();
    second.destroy();
    expect(closed).toBe(true);
  });
});

describe("webhook intake: health details", () => {
  it("only loopback callers see queue and worker details; anyone else gets { ok }", () => {
    const h = { db: true, queued: 3 };
    for (const a of ["127.0.0.1", "::1", "::ffff:127.0.0.1"]) expect(healthBody(a, h, 2)).toEqual({ ok: true, db: true, running: 2, queued: 3 });
    for (const a of ["10.0.0.9", "::ffff:10.0.0.9", undefined]) expect(healthBody(a, h, 2)).toEqual({ ok: true });
    expect(healthBody("10.0.0.9", { db: false, queued: 0 }, 0)).toEqual({ ok: false });
  });
});

describe("webhook intake: health", () => {
  it("GET /healthz reports worker and queue status", async () => {
    const { url } = await server();
    const r = await fetch(`${url}/healthz`);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ ok: true, db: true, running: 1, queued: 7 });
  });
});

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

describeDb("webhook intake with the real queue (PostgreSQL)", { timeout: 60_000 }, () => {
  it("a duplicate push is queued once; healthz reads the database", async () => {
    const schema = `scanx_hook_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const db = openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });
    try {
      await migrate(db);
      const s = await startWebhookServer({ db, config: config(), env, port: 0, log: () => {}, running: () => 0 });
      close = s.close;
      const body = fixture("github-push.json");
      const send = () => fetch(`http://127.0.0.1:${s.port}/hooks/github`, {
        method: "POST", body, headers: { "x-github-event": "push", "x-hub-signature-256": sign(body) },
      });
      const [a, b] = [await send(), await send()];
      expect(a.status).toBe(202);
      const first = await a.json() as { queued: number[] };
      expect(await b.json()).toEqual({ queued: first.queued, duplicate: true });
      const rows = await listRequests(db, { limit: 10 });
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ source: "github-webhook", ref: "0d1a26e67d8f5eaf1f6ba5c57fc3c7d91ac0fd1c", requestedBy: "ada" });
      const h = await fetch(`http://127.0.0.1:${s.port}/healthz`);
      expect(await h.json()).toEqual({ ok: true, db: true, running: 0, queued: 1 });
    } finally {
      await close?.();
      close = null;
      await db.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await closeDb(db);
    }
  });
});
