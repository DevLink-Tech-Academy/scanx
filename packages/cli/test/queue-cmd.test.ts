import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { claimNext, closeDb, completeRequest, openDb } from "@scanx-sec/history";
import { runQueue, type QueueArgs } from "../src/commands/queue.js";

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

function project(schema: string, domains = "[example.test]"): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-queue-cmd-"));
  writeFileSync(join(root, "scanx.yaml"),
    `history:\n  schema: ${schema}\nqueue:\n  allowedRepos: ['https://github.com/acme/*']\n  maxAttempts: 4\n  allowedEmailDomains: ${domains}\n`);
  return root;
}

const dropSchema = async (schema: string) => {
  const c = new pg.Client({ connectionString: TEST_DB_URL });
  await c.connect();
  try { await c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await c.end(); }
};

describe("scanx queue (no database needed)", () => {
  const root = project("scanx_unused");
  const env = { SCANX_DB_URL: "postgres://nobody@127.0.0.1:1/none" };
  const q = (cmd: Parameters<typeof runQueue>[0], args: Partial<QueueArgs>) => runQueue(cmd, { rootDir: root, format: "console", ...args }, env);

  it("refuses a repo outside queue.allowedRepos before connecting", async () => {
    const r = await q("submit", { repoUrl: "https://github.com/other/app" });
    expect(r.exitCode).toBe(1);
    expect(r.output).toMatch(/not in queue\.allowedRepos/);
    const s = await q("submit", { repoUrl: "git@github.com:acme/app.git" });
    expect(s.exitCode).toBe(1);
    expect(s.output).toMatch(/https/);
  });

  it("validates analyzers, fail-on, priority, limit, status and ids before connecting", async () => {
    expect((await q("submit", { repoUrl: "https://github.com/acme/app", analyzers: ["secrets", "nope"] })).output).toMatch(/analyzer 'nope'/);
    expect((await q("submit", { repoUrl: "https://github.com/acme/app", failOn: "HIGH" })).output).toMatch(/--fail-on/);
    expect((await q("submit", { repoUrl: "https://github.com/acme/app", priority: 1.5 })).output).toMatch(/--priority/);
    expect((await q("submit", { repoUrl: "https://github.com/acme/app", emailTo: "not-an-address" })).output).toMatch(/--email-to/);
    expect((await q("list", { limit: 0 })).output).toMatch(/--limit/);
    expect((await q("list", { status: "weird" })).output).toMatch(/--status/);
    expect((await q("show", { id: Number.NaN })).output).toMatch(/request id/);
    for (const r of await Promise.all([
      q("submit", { repoUrl: "https://github.com/acme/app", analyzers: ["nope"] }), q("list", { limit: 0 }),
    ])) expect(r.exitCode).toBe(1);
  });

  it("--email-to must be in queue.allowedEmailDomains, and is refused when the list is empty", async () => {
    const outside = await q("submit", { repoUrl: "https://github.com/acme/app", emailTo: "someone@evil.test" });
    expect(outside.exitCode).toBe(1);
    expect(outside.output).toMatch(/allowedEmailDomains/);
    const open = project("scanx_unused", "[]");
    const none = await runQueue("submit", { rootDir: open, format: "console", repoUrl: "https://github.com/acme/app", emailTo: "lead@example.test" }, env);
    expect(none.exitCode).toBe(1);
    expect(none.output).toMatch(/allowedEmailDomains/);
  });

  it("a database it cannot reach is exit 2 with the password masked", async () => {
    const r = await runQueue("list", { rootDir: root, format: "console" }, { SCANX_DB_URL: "postgres://u:s3cret@127.0.0.1:1/none" });
    expect(r.exitCode).toBe(2);
    expect(r.output).not.toContain("s3cret");
  });

  it("a refused connection to localhost names the reason (Node's AggregateError has an empty message)", async () => {
    const port = await closedPort();
    const r = await runQueue("list", { rootDir: root, format: "console" }, { SCANX_DB_URL: `postgres://u:s3cret@localhost:${port}/none` });
    expect(r.exitCode).toBe(2);
    expect(r.output).toMatch(new RegExp(`cannot use .*localhost:${port}/none: .*ECONNREFUSED`));
    expect(r.output).not.toContain("s3cret");
  });
});

/** A localhost port nothing listens on (bound, then released). */
async function closedPort(): Promise<number> {
  const srv = createServer();
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as AddressInfo).port;
  await new Promise<void>((r) => srv.close(() => r()));
  return port;
}

describeDb("scanx queue commands (PostgreSQL)", { timeout: 60000 }, () => {
  it("submit, list, show, cancel and retry", async () => {
    const schema = `scanx_qcmd_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const env = { SCANX_DB_URL: TEST_DB_URL };
    const root = project(schema);
    const q = (cmd: Parameters<typeof runQueue>[0], args: Partial<QueueArgs> = {}) =>
      runQueue(cmd, { rootDir: root, format: "console", ...args }, env);
    try {
      // Read commands never create the schema.
      const before = await q("list");
      expect(before.exitCode).toBe(1);
      expect(before.output).toMatch(/no scan queue/);

      const sub = await q("submit", {
        repoUrl: "https://GitHub.com/acme/app.git", ref: "develop", emailTo: "lead@example.test",
        analyzers: ["secrets"], failOn: "medium", priority: 3, requestedBy: "ada",
      });
      expect(sub.exitCode).toBe(0);
      const id = Number(/#(\d+)/.exec(sub.output)![1]);
      expect(sub.output).toMatch(/queued request #\d+ https:\/\/github\.com\/acme\/app@develop/);

      const list = await q("list", { format: "json" });
      expect(list.exitCode).toBe(0);
      const rows = JSON.parse(list.output);
      expect(rows).toHaveLength(1);
      expect(Object.keys(rows[0])).toEqual([
        "id", "repoUrl", "ref", "branch", "requestedBy", "emailTo", "options", "source", "status", "priority", "attempts", "maxAttempts",
        "submittedAt", "startedAt", "finishedAt", "heartbeatAt", "workerId", "claimToken", "scanId", "exitCode", "error", "dedupeKey",
      ]);
      expect(rows[0]).toMatchObject({
        id, repoUrl: "https://github.com/acme/app", ref: "develop", requestedBy: "ada", emailTo: "lead@example.test",
        options: { analyzers: ["secrets"], failOn: "medium" }, source: "cli", status: "queued", priority: 3, maxAttempts: 4,
      });
      const consoleList = await q("list");
      expect(consoleList.output).toMatch(new RegExp(`#${id}\\s+queued`));
      expect(consoleList.output).toContain("github.com/acme/app@develop");

      const show = await q("show", { id });
      expect(show.exitCode).toBe(0);
      expect(show.output).toMatch(/status:\s+queued/);
      expect(JSON.parse((await q("show", { id, format: "json" })).output).id).toBe(id);
      expect((await q("show", { id: id + 999 })).exitCode).toBe(1);

      // A second request, run and failed by a "worker".
      const other = await q("submit", { repoUrl: "https://github.com/acme/lib" });
      const otherId = Number(/#(\d+)/.exec(other.output)![1]);
      expect(JSON.parse((await q("show", { id: otherId, format: "json" })).output).requestedBy).toBeTruthy();

      expect((await q("cancel", { id })).exitCode).toBe(0);
      const again = await q("cancel", { id });
      expect(again.exitCode).toBe(1);
      expect(again.output).toMatch(/cancelled/);
      expect((await q("list", { status: "cancelled", format: "json" })).output).toContain(`"id": ${id}`);

      const db = openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });
      try {
        const claimed = await claimNext(db, "w1");
        expect(claimed!.id).toBe(otherId);
        expect((await q("retry", { id: otherId })).exitCode).toBe(1); // running
        await completeRequest(db, otherId, claimed!.claimToken!, { status: "failed", error: "clone failed" });
      } finally {
        await closeDb(db);
      }
      const retried = await q("retry", { id: otherId });
      expect(retried.exitCode).toBe(0);
      expect(JSON.parse((await q("show", { id: otherId, format: "json" })).output)).toMatchObject({ status: "queued", attempts: 0 });
    } finally {
      await dropSchema(schema);
    }
  });
});
