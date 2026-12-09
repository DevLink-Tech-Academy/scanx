import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SMTPServer } from "smtp-server";
import { closeDb, migrate, openDb } from "@scanx-sec/history";
import {
  checkConfig, checkDb, checkEnvFile, checkGit, checkService, checkSmtp, checkWebhook, formatChecks, sendTestMail,
} from "../src/setup/checks.js";

const TOKEN = "ghp_setupcheck_0123456789abcdef";

function bareRepo(): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-setup-git-"));
  const work = join(root, "work");
  const bare = join(root, "origin.git");
  const g = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@x.test", "-c", "commit.gpgsign=false", ...a], { cwd, stdio: "pipe" });
  execFileSync("git", ["init", "-q", "--bare", "-b", "main", bare]);
  execFileSync("git", ["init", "-q", "-b", "main", work]);
  writeFileSync(join(work, "a.txt"), "one\n");
  g(work, "add", ".");
  g(work, "commit", "-q", "-m", "one");
  g(work, "push", "-q", bare, "main");
  return bare;
}

describe("checkGit (git ls-remote with the worker's auth header)", { timeout: 60_000 }, () => {
  it("ok against a reachable repository", async () => {
    const bare = bareRepo();
    const r = await checkGit("https://github.com/acme/app", { SCANX_GITHUB_TOKEN: TOKEN, PATH: process.env.PATH }, {
      timeoutMs: 30_000, remoteOverride: () => pathToFileURL(bare).href,
    });
    expect(r).toMatchObject({ name: "git", status: "ok" });
    expect(r.detail).toMatch(/1 branch/);
  });

  it("the token goes only into a GIT_CONFIG_* header, and a failure message masks it", async () => {
    let seen: { args: string[]; env: Record<string, string | undefined> } | null = null;
    const r = await checkGit("https://github.com/acme/app", { SCANX_GITHUB_TOKEN: TOKEN }, {
      timeoutMs: 30_000,
      exec: async (args, o) => {
        seen = { args, env: o.env };
        throw new Error(`git ls-remote failed: fatal: Authentication failed for x-access-token:${TOKEN} ${Buffer.from(`x-access-token:${TOKEN}`).toString("base64")}`);
      },
    });
    expect(r.status).toBe("failed");
    expect(r.detail).not.toContain(TOKEN);
    expect(r.detail).not.toContain(Buffer.from(`x-access-token:${TOKEN}`).toString("base64"));
    expect(r.detail).toMatch(/Authentication failed/);
    expect(seen!.args.join(" ")).not.toContain(TOKEN);
    expect(seen!.args).toContain("protocol.file.allow=never");
    expect(Object.values(seen!.env).some((v) => v?.startsWith("Authorization: Basic "))).toBe(true);
    expect(seen!.env.SCANX_GITHUB_TOKEN).toBeUndefined();
  });

  it("uses and masks the owner's own SCANX_GITHUB_TOKEN_<OWNER>, as the worker does", async () => {
    const OWN = "ghp_owner_check_0123456789abcdef";
    const b64 = Buffer.from(`x-access-token:${OWN}`).toString("base64");
    let header: string | undefined;
    const r = await checkGit("https://github.com/ExampleLabs/app", { SCANX_GITHUB_TOKEN: TOKEN, SCANX_GITHUB_TOKEN_EXAMPLELABS: OWN }, {
      timeoutMs: 30_000,
      exec: async (_args, o) => {
        header = Object.values(o.env).find((v) => v?.startsWith("Authorization: Basic "));
        throw new Error(`fatal: Authentication failed for ${OWN} ${b64}`);
      },
    });
    expect(header).toBe(`Authorization: Basic ${b64}`);
    expect(r.status).toBe("failed");
    expect(r.detail).not.toContain(OWN);
    expect(r.detail).not.toContain(b64);
  });

  it("refuses a URL the queue would refuse", async () => {
    const r = await checkGit("http://github.com/acme/app", {}, { timeoutMs: 1000 });
    expect(r.status).toBe("failed");
    expect(r.detail).toMatch(/https/);
  });
});

describe("checkSmtp / sendTestMail", { timeout: 30_000 }, () => {
  let server: SMTPServer;
  let port: number;
  const inbox: { to: string[]; raw: string }[] = [];
  beforeAll(async () => {
    server = new SMTPServer({
      hideSTARTTLS: true, allowInsecureAuth: true, logger: false,
      onAuth(auth, _s, cb) {
        if (auth.username === "relay" && auth.password === "right-pass") cb(null, { user: "relay" });
        else cb(new Error("535 authentication failed"));
      },
      onData(stream, session, cb) {
        const chunks: Buffer[] = [];
        stream.on("data", (c: Buffer) => chunks.push(c));
        stream.on("end", () => { inbox.push({ to: session.envelope.rcptTo.map((r) => r.address), raw: Buffer.concat(chunks).toString() }); cb(); });
      },
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.server.address() as AddressInfo).port;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));
  const env = (password: string) => ({
    SCANX_SMTP_HOST: "127.0.0.1", SCANX_SMTP_PORT: String(port), SCANX_SMTP_TLS: "off", SCANX_SMTP_USER: "relay",
    SCANX_SMTP_PASSWORD: password, SCANX_SMTP_FROM: "scanx@example.test",
  });

  it("ok when connect and login work; failed (password masked) when they do not", async () => {
    expect(await checkSmtp(env("right-pass"), 5000)).toMatchObject({ name: "smtp", status: "ok" });
    const bad = await checkSmtp(env("wrong-pass-xyz"), 5000);
    expect(bad.status).toBe("failed");
    expect(bad.detail).not.toContain("wrong-pass-xyz");
    expect((await checkSmtp({}, 5000)).status).toBe("failed");
  });

  it("sends a test mail", async () => {
    const r = await sendTestMail(env("right-pass"), "ops@example.test", 5000);
    expect(r.status).toBe("ok");
    expect(inbox.at(-1)!.to).toEqual(["ops@example.test"]);
    expect(inbox.at(-1)!.raw).toMatch(/scanx setup/);
  });
});

describe("checkService (fake exec)", () => {
  const exec = (out: string, fail = false) => {
    const calls: { cmd: string; args: string[] }[] = [];
    return { calls, fn: async (cmd: string, args: string[]) => { calls.push({ cmd, args }); if (fail) throw new Error("inactive"); return { stdout: out, stderr: "" }; } };
  };
  it("systemd: systemctl is-active", async () => {
    const e = exec("active\n");
    expect(await checkService({ platform: "systemd", name: "scanx-worker", workdir: "/var/lib/scanx" }, e.fn)).toMatchObject({ status: "ok" });
    expect(e.calls).toEqual([{ cmd: "systemctl", args: ["is-active", "scanx-worker"] }]);
    expect((await checkService({ platform: "systemd", name: "w", workdir: "/x" }, exec("", true).fn)).status).toBe("failed");
  });
  it("windows: the WinSW exe's status", async () => {
    const e = exec("Started\n");
    expect(await checkService({ platform: "windows", name: "scanx-worker", workdir: "C:\\scanx" }, e.fn)).toMatchObject({ status: "ok" });
    expect(e.calls[0]!.cmd).toBe(join("C:\\scanx", "service", "scanx-worker.exe"));
    expect(e.calls[0]!.args).toEqual(["status"]);
    expect((await checkService({ platform: "windows", name: "w", workdir: "C:\\x" }, exec("Stopped").fn)).status).toBe("failed");
  });
  it("docker: a running worker container", async () => {
    const e = exec("abc123\n");
    expect(await checkService({ platform: "docker", name: "w", workdir: "/srv/scanx-docker" }, e.fn)).toMatchObject({ status: "ok" });
    expect(e.calls[0]).toEqual({ cmd: "docker", args: ["compose", "--project-directory", "/srv/scanx-docker", "ps", "--status", "running", "--quiet", "worker"] });
    expect((await checkService({ platform: "docker", name: "w", workdir: "/x" }, exec("").fn)).status).toBe("failed");
  });
});

describe("checkWebhook", () => {
  let server: Server;
  let status = 200;
  beforeAll(async () => {
    server = createServer((req, res) => {
      res.writeHead(req.url === "/healthz" ? status : 404, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: status === 200, queued: 2 }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));
  it("ok on a healthy /healthz (a 0.0.0.0 listener is probed on loopback); failed on 503 or nothing listening", async () => {
    const port = (server.address() as AddressInfo).port;
    expect(await checkWebhook("0.0.0.0", port, 5000)).toMatchObject({ name: "webhook", status: "ok" });
    status = 503;
    expect((await checkWebhook("127.0.0.1", port, 5000)).status).toBe("failed");
    const closed = createServer();
    await new Promise<void>((r) => closed.listen(0, "127.0.0.1", r));
    const free = (closed.address() as AddressInfo).port;
    await new Promise<void>((r) => closed.close(() => r()));
    expect((await checkWebhook("127.0.0.1", free, 2000)).status).toBe("failed");
  });
});

describe("checkEnvFile / checkConfig / formatChecks", () => {
  it("a missing env file fails; a POSIX file readable by others fails", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-chk-"));
    expect(checkEnvFile(join(dir, "none.env"), process.platform).status).toBe("failed");
    const p = join(dir, "w.env");
    writeFileSync(p, "A=1\n", { mode: 0o644 });
    const r = checkEnvFile(p, process.platform);
    expect(r.status).toBe(process.platform === "win32" ? "ok" : "failed");
  });

  it("config: loads, and an empty allowlist fails", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-chk-"));
    writeFileSync(join(dir, "scanx.yaml"), "queue:\n  allowedRepos: []\n");
    expect(checkConfig(dir).status).toBe("failed");
    writeFileSync(join(dir, "scanx.yaml"), "queue:\n  allowedRepos: ['https://github.com/acme/**']\n");
    expect(checkConfig(dir)).toMatchObject({ status: "ok" });
    writeFileSync(join(dir, "scanx.yaml"), "queue:\n  concurrency: 0\n");
    expect(checkConfig(dir).detail).toMatch(/queue\.concurrency/);
  });

  it("formats a table", () => {
    const t = formatChecks([{ name: "database", status: "ok", detail: "schema v4" }, { name: "git", status: "failed", detail: "boom" }]);
    expect(t).toMatch(/database\s+ok\s+schema v4/);
    expect(t).toMatch(/git\s+FAILED\s+boom/);
  });
});

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
(TEST_DB_URL ? describe : describe.skip)("checkDb (real PostgreSQL)", { timeout: 60_000 }, () => {
  it("fails before migrate, ok after; the password never appears", async () => {
    const schema = `scanx_setupchk_${process.pid}_${randomBytes(3).toString("hex")}`;
    const before = await checkDb(TEST_DB_URL!, schema, 5000);
    expect(before.status).toBe("failed");
    const db = openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });
    try {
      await migrate(db);
      const after = await checkDb(TEST_DB_URL!, schema, 5000);
      expect(after).toMatchObject({ name: "database", status: "ok" });
      const pw = new URL(TEST_DB_URL!).password;
      if (pw) expect(after.detail).not.toContain(`:${pw}@`);
      const wrong = TEST_DB_URL!.replace(/:\/\/([^:/@]+)(:[^@]*)?@/, "://$1:definitely-wrong-pw@");
      const bad = await checkDb(wrong, schema, 5000);
      expect(bad.status).toBe("failed");
      expect(bad.detail).not.toContain("definitely-wrong-pw");
    } finally {
      await db.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await closeDb(db);
    }
  });
});
