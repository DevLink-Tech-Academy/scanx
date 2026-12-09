import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { createServer, type AddressInfo } from "node:net";
import { createServer as createHttpServer } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SMTPServer } from "smtp-server";
import { loadConfig } from "@scanx-sec/core";
import { closeDb, getRequest, migrate, openDb, requeueStale, submitRequest, type Db } from "@scanx-sec/history";
import { runScan, type ScanOptions, type ScanResult } from "@scanx-sec/cli";
import { GitWorkspace } from "../src/queue/git-workspace.js";
import { jobLogLines, logSafe, queueAnalyzers, queueAnalyzersNote, Worker, workerSecrets } from "../src/queue/worker.js";
import { loadEnvFile, mergeEnv, parseEnvFile } from "../src/queue/env-file.js";
import { runWorkerCli } from "../src/commands/worker.js";
import { childEnv, forkJobRunner, jobNotes, type JobRunner, type ScanJobOptions } from "../src/queue/job-runner.js";

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;
const TOKEN = "ghp_workertoken_0123456789abcdef";

describe("env file", () => {
  it("parses KEY=VALUE lines, comments, export and quotes, with no expansion", () => {
    const text = [
      "﻿# secrets for the worker",
      "SCANX_DB_URL=postgres://u:p@h/db",
      "",
      "export SCANX_SMTP_HOST = smtp.example.test ",
      "SCANX_SMTP_PASSWORD=\"pa ss#word\"",
      "SCANX_A='$HOME and ${X}'",
      "SCANX_B=$HOME",
      "SCANX_EMPTY=",
      "SCANX_EQ=a=b=c\r",
    ].join("\n");
    expect(parseEnvFile(text)).toEqual({
      SCANX_DB_URL: "postgres://u:p@h/db",
      SCANX_SMTP_HOST: "smtp.example.test",
      SCANX_SMTP_PASSWORD: "pa ss#word",
      SCANX_A: "$HOME and ${X}",
      SCANX_B: "$HOME",
      SCANX_EMPTY: "",
      SCANX_EQ: "a=b=c",
    });
  });

  it("rejects a malformed line by number without echoing its content", () => {
    expect(() => parseEnvFile("OK=1\nthis is secret-ish\n")).toThrow(/line 2/);
    expect(() => parseEnvFile("OK=1\nthis is secret-ish\n")).not.toThrow(/secret-ish/);
    expect(() => parseEnvFile("1BAD=x")).toThrow(/line 1/);
  });

  it("loads a file; existing environment variables win", () => {
    const f = join(mkdtempSync(join(tmpdir(), "scanx-env-")), "worker.env");
    writeFileSync(f, "SCANX_X=from-file\nSCANX_Y=file-only\n");
    const vars = loadEnvFile(f);
    expect(mergeEnv({ SCANX_X: "from-env" }, vars)).toEqual({ SCANX_X: "from-env", SCANX_Y: "file-only" });
    expect(() => loadEnvFile(join(tmpdir(), "no-such-scanx.env"))).toThrow(/cannot read/);
  });
});

describe("scan process environment", () => {
  const full = {
    PATH: "/usr/bin", SCANX_DB_URL: "postgres://u:p@h/db", PGPASSWORD: "p", SCANX_SMTP_HOST: "smtp", SCANX_SMTP_PASSWORD: "sp",
    SCANX_GITHUB_TOKEN: "t1", SCANX_AZDO_TOKEN: "t2", SCANX_GITHUB_WEBHOOK_SECRET: "w", SCANX_AZDO_HOOK_PASSWORD: "hp",
    ANTHROPIC_API_KEY: "ak", OPENAI_API_KEY: "ok", HTTPS_PROXY: "http://proxy", RANDOM_SECRET: "r",
  };
  const cfg = (yaml: string) => {
    const d = mkdtempSync(join(tmpdir(), "scanx-cenv-"));
    writeFileSync(join(d, "scanx.yaml"), yaml);
    return loadConfig(d);
  };

  it("is an allowlist: history and SMTP yes; git tokens, webhook secrets, AI keys and anything else no", () => {
    expect(childEnv(full, cfg(""))).toEqual({
      PATH: "/usr/bin", SCANX_DB_URL: "postgres://u:p@h/db", PGPASSWORD: "p", SCANX_SMTP_HOST: "smtp", SCANX_SMTP_PASSWORD: "sp",
      GIT_TERMINAL_PROMPT: "0",
    });
  });

  it("the worker masks AI API keys (a forwarded 'ai: triage unavailable' note cannot leak one)", () => {
    const s = workerSecrets({ ...full, SCANX_AI_API_KEY: "sk", DEEPSEEK_API_KEY: "dk" });
    expect(s).toEqual(expect.arrayContaining(["ak", "ok", "sk", "dk"]));
  });

  it("per-owner git tokens never reach the scan process, and the worker masks them", () => {
    const e = { ...full, SCANX_GITHUB_TOKEN_EXAMPLELABS: "per-owner-gh", SCANX_AZDO_TOKEN_CONTOSO: "per-org-az" };
    const c = childEnv(e, cfg(""));
    expect(c.SCANX_GITHUB_TOKEN_EXAMPLELABS).toBeUndefined();
    expect(c.SCANX_AZDO_TOKEN_CONTOSO).toBeUndefined();
    expect(workerSecrets(e)).toEqual(expect.arrayContaining(["per-owner-gh", "per-org-az", "t1", "t2"]));
  });

  it("adds AI keys only when the worker's config enables AI, and queue.passEnv names", () => {
    const e = childEnv(full, cfg("ai:\n  enabled: true\nqueue:\n  passEnv: [HTTPS_PROXY]\n"));
    expect(e).toMatchObject({ ANTHROPIC_API_KEY: "ak", OPENAI_API_KEY: "ok", HTTPS_PROXY: "http://proxy" });
    expect(e.SCANX_GITHUB_TOKEN).toBeUndefined();
    expect(e.RANDOM_SECRET).toBeUndefined();
  });
});

describe("queued scans' analyzers and advisory database come from the worker's config", () => {
  const cfg = (yaml: string) => {
    const d = mkdtempSync(join(tmpdir(), "scanx-qan-"));
    writeFileSync(join(d, "scanx.yaml"), yaml);
    return loadConfig(d);
  };
  it("the worker decides when its scanx.yaml names analyzers or enables sca; otherwise the repo does", () => {
    expect(queueAnalyzers(cfg(""), false)).toBeUndefined();
    expect(queueAnalyzers(cfg("sca:\n  enabled: true\n"), false)).toEqual(["secrets", "sast", "sca"]);
    expect(queueAnalyzers(cfg("analyzers: [secrets]\n"), true)).toEqual(["secrets"]);
  });

  it("the worker says at start which config decides queued scans' analyzers", () => {
    expect(queueAnalyzersNote(cfg("analyzers: [secrets, sast]\n"), true))
      .toBe("queued scans run the worker's analyzers: secrets, sast (its scanx.yaml names them)");
    expect(queueAnalyzersNote(cfg("sca:\n  enabled: true\n"), false))
      .toBe("queued scans run the worker's analyzers: secrets, sast, sca (its scanx.yaml enables sca)");
    expect(queueAnalyzersNote(cfg(""), false)).toBe("queued scans use each repository's own analyzers (the worker's scanx.yaml names none)");
  });

  it("sca.dbPath of the worker, never the queued repo's", async () => {
    const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.20" } } });
    const root = mkdtempSync(join(tmpdir(), "scanx-qsca-"));
    writeFileSync(join(root, "package-lock.json"), lock);
    writeFileSync(join(root, "scanx.yaml"), "sca:\n  dbPath: ./repo-chosen-db\n");
    const workerDb = join(mkdtempSync(join(tmpdir(), "scanx-qsca-db-")), "osv");
    const r = await runScan({ rootDir: root, format: "json", analyzers: ["sca"], scaOverride: { dbPath: workerDb }, env: { SCANX_HISTORY: "off" } });
    const warnings: string[] = JSON.parse(r.output).summary.warnings;
    expect(warnings.join("\n")).toContain(workerDb);
    expect(warnings.join("\n")).not.toContain("repo-chosen-db");
  }, 60_000);
});

describe("worker log lines cannot be forged", () => {
  it("control characters (a repo file name with a newline or carriage return) are escaped", () => {
    expect(logSafe("scanx worker: #3 [secrets] skipped binary file a\nscanx worker: #42 email: sent to ceo@corp"))
      .toBe("scanx worker: #3 [secrets] skipped binary file a\\nscanx worker: #42 email: sent to ceo@corp");
    expect(logSafe("x\ry\tz\u0000\u001b[31m\u007f")).toBe("x\\ry\\tz\\x00\\x1b[31m\\x7f");
    expect(logSafe("plain — ünïcode")).toBe("plain — ünïcode");
  });
});

describe("job log lines", () => {
  it("the email outcome first, then the job's warnings and stderr notes, capped at queue.logWarningsMax", () => {
    expect(jobLogLines({ exitCode: 1, stderr: [], email: "sent to ada@example.test", notes: ["[sast] java grammar failed to load (x)", "  "] }, 5))
      .toEqual(["email: sent to ada@example.test", "[sast] java grammar failed to load (x)"]);
    expect(jobLogLines({ exitCode: 0, stderr: [], notes: ["a", "b", "c"] }, 2)).toEqual(["a", "b", "1 more warning in the scan's report"]);
    expect(jobLogLines({ exitCode: 0, stderr: [], notes: ["a", "b", "c", "d"] }, 0)).toEqual(["4 more warnings in the scan's report"]);
    expect(jobLogLines({ exitCode: 0, stderr: [] }, 5)).toEqual([]);
  });

  it("per-file skip notices become one count line; other warnings and non-email stderr follow", () => {
    const output = JSON.stringify({ summary: { warnings: [
      "[secrets] skipped binary file a.png", "[sast] skipped binary file a.png", "[secrets] skipped large file b.js",
      "[secrets] could not read c.ts", "[sast] java grammar failed to load (x) — 1 file(s) not analyzed",
    ] } });
    expect(jobNotes(output, ["scan history: recorded", "scanx: report emailed to a@b.test"], ["scanx: report emailed to a@b.test"])).toEqual([
      "notes: 4 file(s) skipped (binary 2, too-large 1, unreadable 1)",
      "[sast] java grammar failed to load (x) — 1 file(s) not analyzed",
      "scan history: recorded",
    ]);
    expect(jobNotes("not json", [], [])).toEqual([]);
  });

  it("the scan child reports the email outcome and the scan's warnings separately from its stderr", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-child-"));
    writeFileSync(join(root, "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
    writeFileSync(join(root, "blob.bin"), Buffer.from([0x41, 0, 0x42]));
    const env = { PATH: process.env.PATH, Path: process.env.Path, SystemRoot: process.env.SystemRoot, SCANX_HISTORY: "off" };
    const r = await forkJobRunner({ killGraceMs: 300 })({
      options: { rootDir: root, format: "json", email: true, emailTo: "ada@example.test", emailMode: "always", analyzers: ["secrets"] },
      env, signal: new AbortController().signal,
    });
    expect(r.exitCode).toBe(1);
    expect(r.email).toBe("not sent (SMTP is not configured: set SCANX_SMTP_HOST, SCANX_SMTP_FROM)");
    expect(r.notes).toContain("notes: 1 file(s) skipped (binary 1)");
    expect((r.notes ?? []).some((n) => n.includes("report not emailed"))).toBe(false);
    expect(r.stderr).toContain("scanx: report not emailed: SMTP is not configured: set SCANX_SMTP_HOST, SCANX_SMTP_FROM");
  }, 60_000);
});

/* ---------------- DB-backed worker tests ---------------- */

interface Received { to: string[]; raw: string }
let server: SMTPServer;
let smtpPort: number;
const inbox: Received[] = [];

const git = (cwd: string, ...a: string[]) =>
  execFileSync("git", ["-c", "user.name=Ada Committer", "-c", "user.email=ada@example.test", "-c", "commit.gpgsign=false", ...a],
    { cwd, stdio: "pipe" }).toString().trim();

function remoteRepo(scanxYaml?: string): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-wrk-"));
  const work = join(root, "work");
  const bare = join(root, "origin.git");
  execFileSync("git", ["init", "-q", "--bare", "-b", "main", bare]);
  execFileSync("git", ["init", "-q", "-b", "main", work]);
  mkdirSync(join(work, "src"));
  writeFileSync(join(work, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
  if (scanxYaml !== undefined) writeFileSync(join(work, "scanx.yaml"), scanxYaml);
  git(work, "add", ".");
  git(work, "commit", "-q", "-m", "init");
  git(work, "remote", "add", "origin", bare);
  git(work, "push", "-q", "origin", "main");
  return bare;
}

function workerSetup(schema: string, queueYaml: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), "scanx-wcfg-"));
  const defaults = ["allowedRepos: ['https://github.com/acme/*']", "pollMs: 100", "heartbeatMs: 200"];
  const key = (l: string) => l.split(":")[0];
  const queue = [...defaults.filter((d) => !queueYaml.some((l) => key(l) === key(d))), ...queueYaml];
  writeFileSync(join(dir, "scanx.yaml"), ["history:", `  schema: ${schema}`, "queue:", ...queue.map((l) => `  ${l}`)].join("\n"));
  return { dir, config: loadConfig(dir) };
}

const env = () => ({
  SCANX_DB_URL: TEST_DB_URL, SCANX_GITHUB_TOKEN: TOKEN,
  SCANX_SMTP_HOST: "127.0.0.1", SCANX_SMTP_PORT: String(smtpPort), SCANX_SMTP_TLS: "off", SCANX_SMTP_FROM: "scanx@example.test",
});

/** A fake scan as a job runner (no child process). */
const viaScan = (fn: (o: ScanOptions) => Promise<ScanResult>): JobRunner => async (job) => {
  const r = await fn({ ...job.options, env: job.env, signal: job.signal });
  return { exitCode: r.exitCode, stderr: r.stderr, ...(r.scanId !== undefined ? { scanId: r.scanId } : {}), ...(r.email ? { email: r.email.outcome } : {}) };
};

const newReq = { repoUrl: "https://github.com/acme/app", requestedBy: "ada", source: "cli" as const, maxAttempts: 3 };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(check: () => Promise<boolean>, ms = 60_000): Promise<void> {
  const end = Date.now() + ms;
  while (!(await check())) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await sleep(100);
  }
}

describeDb("scanx worker (PostgreSQL, local bare repo, fake SMTP)", { timeout: 180_000 }, () => {
  beforeAll(async () => {
    server = new SMTPServer({
      hideSTARTTLS: true, authOptional: true, logger: false,
      onData(stream, session, cb) {
        const chunks: Buffer[] = [];
        stream.on("data", (c: Buffer) => chunks.push(c));
        stream.on("end", () => { inbox.push({ to: session.envelope.rcptTo.map((r) => r.address), raw: Buffer.concat(chunks).toString("latin1") }); cb(); });
      },
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    smtpPort = (server.server.address() as AddressInfo).port;
  });
  afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

  let db: Db;
  let schema: string;
  const fresh = async () => {
    schema = `scanx_wrk_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    db = openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });
    await migrate(db);
  };
  const drop = async () => {
    try { await db.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await closeDb(db); }
  };

  it("--once runs one queued request end to end: scanned, recorded, emailed, done with scan id and exit code", async () => {
    await fresh();
    try {
      const bare = remoteRepo();
      const { config } = workerSetup(schema);
      const logs: string[] = [];
      const workspace = new GitWorkspace({
        workDir: mkdtempSync(join(tmpdir(), "scanx-wwd-")), env: env(), timeoutMs: 60_000, remoteOverride: () => pathToFileURL(bare).href,
      });
      const w = new Worker({ db, config, env: env(), workerId: "test:1", workspace, log: (l) => logs.push(l) });
      const { id } = await submitRequest(db, { ...newReq, options: { analyzers: ["secrets"] } });
      const before = inbox.length;
      expect(await w.runOnce()).toBe(true);
      const r = await getRequest(db, id);
      expect(r).toMatchObject({ status: "done", exitCode: 1, attempts: 1, error: null });
      expect(r!.scanId).toBeGreaterThan(0);
      const scan = await db.pool.query(`SELECT branch, committer_email, analyzers FROM "${schema}".scans WHERE id = $1`, [r!.scanId]);
      expect(scan.rows[0]).toMatchObject({ branch: "main", committer_email: "ada@example.test", analyzers: ["secrets"] });
      expect(inbox.length).toBe(before + 1);
      expect(inbox[before]!.to).toEqual(["ada@example.test"]);
      expect(logs).toContain(`scanx worker: #${id} running github.com/acme/app`);
      expect(logs).toContain(`scanx worker: #${id} done scan #${r!.scanId} exit 1`);
      expect(logs).toContain(`scanx worker: #${id} email: sent to ada@example.test`);
      expect(logs.join("\n")).not.toContain(TOKEN);
      expect(await w.runOnce()).toBe(false);
    } finally {
      await drop();
    }
  });

  it("a queued repo's scanx.yaml cannot enable AI with the worker's key, nor pick the project, repo id or main branch", async () => {
    await fresh();
    const hits: string[] = [];
    const ai = createHttpServer((req, res) => { hits.push(req.url ?? ""); res.writeHead(500).end(); });
    await new Promise<void>((r) => ai.listen(0, "127.0.0.1", r));
    const aiPort = (ai.address() as AddressInfo).port;
    try {
      const bare = remoteRepo([
        "ai:", "  enabled: true", "  provider: openai-compatible", `  baseUrl: http://127.0.0.1:${aiPort}/v1`,
        "history:", "  project: victim/project", "  repoId: victim", "  mainBranch: evil",
      ].join("\n"));
      // Even with the key reaching the scan process (passEnv), the repo cannot turn AI on.
      const { config } = workerSetup(schema, ["passEnv: [OPENAI_API_KEY]"]);
      const workspace = new GitWorkspace({
        workDir: mkdtempSync(join(tmpdir(), "scanx-wwd-")), env: env(), timeoutMs: 60_000, remoteOverride: () => pathToFileURL(bare).href,
      });
      const w = new Worker({ db, config, env: { ...env(), OPENAI_API_KEY: "sk-worker-key" }, workerId: "test:ai", workspace, log: () => {} });
      const { id } = await submitRequest(db, { ...newReq, options: { analyzers: ["secrets"] } });
      await w.runOnce();
      const r = await getRequest(db, id);
      expect(r).toMatchObject({ status: "done", exitCode: 1 });
      expect(hits).toEqual([]);
      const row = await db.pool.query(
        `SELECT p.key, p.main_branch, s.repo_id FROM "${schema}".scans s JOIN "${schema}".projects p ON p.id = s.project_id WHERE s.id = $1`,
        [r!.scanId],
      );
      expect(row.rows[0]).toEqual({ key: "github.com/acme/app", main_branch: "main", repo_id: "github.com/acme/app" });
    } finally {
      await new Promise<void>((r) => ai.close(() => r()));
      await drop();
    }
  });

  it("a failing clone fails the request with a masked error; a repo not allowlisted at claim fails too", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema);
      const logs: string[] = [];
      const leaky = {
        checkout: async () => {
          throw new Error(`cloning failed: https://x-access-token:${TOKEN}@github.com/acme/app Authorization: Basic ${Buffer.from(`x-access-token:${TOKEN}`).toString("base64")}`);
        },
      };
      const w = new Worker({ db, config, env: env(), workerId: "test:2", workspace: leaky, log: (l) => logs.push(l) });
      const a = await submitRequest(db, newReq);
      await w.runOnce();
      const ra = await getRequest(db, a.id);
      expect(ra!.status).toBe("failed");
      expect(ra!.error).toMatch(/cloning failed/);
      expect(ra!.error).not.toContain(TOKEN);
      expect(logs.join("\n")).not.toContain(TOKEN);

      // A real clone of a remote that does not exist.
      const missing = new GitWorkspace({
        workDir: mkdtempSync(join(tmpdir(), "scanx-wwd-")), env: env(), timeoutMs: 60_000,
        remoteOverride: () => pathToFileURL(join(tmpdir(), "scanx-no-such-remote.git")).href,
      });
      const w2 = new Worker({ db, config, env: env(), workerId: "test:2b", workspace: missing, log: () => {} });
      const b = await submitRequest(db, newReq);
      await w2.runOnce();
      expect(await getRequest(db, b.id)).toMatchObject({ status: "failed" });
      expect((await getRequest(db, b.id))!.error).toMatch(/cloning https:\/\/github\.com\/acme\/app/);

      const c = await submitRequest(db, { ...newReq, repoUrl: "https://github.com/other/app" });
      await w2.runOnce();
      expect(await getRequest(db, c.id)).toMatchObject({ status: "failed" });
      expect((await getRequest(db, c.id))!.error).toMatch(/not in queue\.allowedRepos/);
    } finally {
      await drop();
    }
  });

  it("email: an email_to outside queue.allowedEmailDomains fails at claim; committers outside the list are not mailed", async () => {
    await fresh();
    try {
      const bare = remoteRepo();
      const { config } = workerSetup(schema, ["allowedEmailDomains: [other.test]"]);
      const workspace = new GitWorkspace({
        workDir: mkdtempSync(join(tmpdir(), "scanx-wwd-")), env: env(), timeoutMs: 60_000, remoteOverride: () => pathToFileURL(bare).href,
      });
      const logs: string[] = [];
      const w = new Worker({ db, config, env: env(), workerId: "test:mail", workspace, log: (l) => logs.push(l) });
      const bad = await submitRequest(db, { ...newReq, emailTo: "x@evil.test", options: { analyzers: ["secrets"] } });
      await w.runOnce();
      expect(await getRequest(db, bad.id)).toMatchObject({ status: "failed" });
      expect((await getRequest(db, bad.id))!.error).toMatch(/allowedEmailDomains/);
      // The committer (ada@example.test) is outside the list: scanned and recorded, not mailed.
      const before = inbox.length;
      const ok = await submitRequest(db, { ...newReq, options: { analyzers: ["secrets"] } });
      await w.runOnce();
      expect(await getRequest(db, ok.id)).toMatchObject({ status: "done", exitCode: 1 });
      expect(inbox.length).toBe(before);
      expect(logs).toContain(`scanx worker: #${ok.id} email: not sent (ada@example.test is outside the allowed email domains)`);
    } finally {
      await drop();
    }
  });

  it("masks the SMTP password and the database password in stored errors and logs", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema);
      const secretEnv = { ...env(), SCANX_SMTP_PASSWORD: "smtp-pw-123", SCANX_DB_URL: "postgres://w:db-pw-456@db.internal/scanx", PGPASSWORD: "pg-pw-789" };
      const leaky = { checkout: async () => { throw new Error("boom smtp-pw-123 db-pw-456 pg-pw-789"); } };
      const logs: string[] = [];
      const w = new Worker({ db, config, env: secretEnv, workerId: "test:mask", workspace: leaky, log: (l) => logs.push(l) });
      const { id } = await submitRequest(db, newReq);
      await w.runOnce();
      const err = (await getRequest(db, id))!.error!;
      for (const s of ["smtp-pw-123", "db-pw-456", "pg-pw-789"]) {
        expect(err).not.toContain(s);
        expect(logs.join("\n")).not.toContain(s);
      }
    } finally {
      await drop();
    }
  });

  it("a scan exceeding jobTimeoutMs fails the request as timed out", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["jobTimeoutMs: 1500"]);
      const dir = mkdtempSync(join(tmpdir(), "scanx-fake-co-"));
      const workspace = { checkout: async () => ({ dir, commit: "a".repeat(40), branch: "main", cleanup: async () => {} }) };
      let aborted = false;
      const slowScan = (o: ScanOptions) => new Promise<ScanResult>((resolve) => {
        o.signal?.addEventListener("abort", () => { aborted = true; resolve({ exitCode: 2, output: "", stderr: [] }); });
      });
      const w = new Worker({ db, config, env: env(), workerId: "test:3", workspace, runJob: viaScan(slowScan), log: () => {} });
      const { id } = await submitRequest(db, newReq);
      await w.runOnce();
      const r = await getRequest(db, id);
      expect(r!.status).toBe("failed");
      expect(r!.error).toMatch(/timed out after 1500 ms/);
      expect(aborted).toBe(true);
    } finally {
      await drop();
    }
  });

  it("stop() mid-job with a short grace puts the request back in the queue", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["graceMs: 200"]);
      const dir = mkdtempSync(join(tmpdir(), "scanx-fake-co-"));
      let cleaned = false;
      const workspace = { checkout: async () => ({ dir, commit: "a".repeat(40), branch: "main", cleanup: async () => { cleaned = true; } }) };
      let started = false;
      const hang = (o: ScanOptions) => new Promise<ScanResult>((resolve) => {
        started = true;
        o.signal?.addEventListener("abort", () => resolve({ exitCode: 2, output: "", stderr: [] }));
      });
      const logs: string[] = [];
      const w = new Worker({ db, config, env: env(), workerId: "test:4", workspace, runJob: viaScan(hang), log: (l) => logs.push(l) });
      const { id } = await submitRequest(db, newReq);
      await w.start();
      await until(async () => started);
      expect((await getRequest(db, id))!.status).toBe("running");
      await w.stop();
      expect(await getRequest(db, id)).toMatchObject({ status: "queued", attempts: 0, workerId: null });
      expect(logs).toContain(`scanx worker: #${id} requeued (worker stopping)`);
      await until(async () => cleaned, 5000);
    } finally {
      await drop();
    }
  });

  it("a worker that reclaims its own stale-requeued request keeps one live job; stop() releases the new claim", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["concurrency: 2", "heartbeatMs: 1500", "graceMs: 200"]);
      const workspace = { checkout: async () => ({ dir: mkdtempSync(join(tmpdir(), "scanx-fake-co-")), commit: "d".repeat(40), branch: "main", cleanup: async () => {} }) };
      let calls = 0;
      let firstAborted = false;
      const hang = (o: ScanOptions) => new Promise<ScanResult>((resolve) => {
        const n = ++calls;
        o.signal?.addEventListener("abort", () => { if (n === 1) firstAborted = true; resolve({ exitCode: 2, output: "", stderr: [] }); });
      });
      const w = new Worker({ db, config, env: env(), workerId: "same-host:1", workspace, runJob: viaScan(hang), log: () => {} });
      const { id } = await submitRequest(db, newReq);
      await w.start();
      await until(async () => calls === 1);
      const first = (await getRequest(db, id))!.claimToken;
      // Another worker's sweeper finds the heartbeat stale and requeues it; this worker claims it again.
      await db.pool.query(`UPDATE "${schema}".scan_requests SET heartbeat_at = now() - interval '1 hour' WHERE id = $1`, [id]);
      expect((await requeueStale(db, 60_000, [])).requeued).toEqual([id]);
      await until(async () => calls === 2);
      await until(async () => firstAborted);
      await until(async () => w.running === 1);
      const now = await getRequest(db, id);
      expect(now!.status).toBe("running");
      expect(now!.claimToken).not.toBe(first);
      await w.stop();
      expect(await getRequest(db, id)).toMatchObject({ status: "queued", claimToken: null });
      expect(w.running).toBe(0);
    } finally {
      await drop();
    }
  });

  it("a webhook request's pushed branch is the scan's --branch (not the branch the commit happens to head)", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema);
      const workspace = { checkout: async () => ({ dir: mkdtempSync(join(tmpdir(), "scanx-fake-co-")), commit: "f".repeat(40), branch: "main", cleanup: async () => {} }) };
      const seen: (string | undefined)[] = [];
      const runJob: JobRunner = async (job) => { seen.push(job.options.branch); return { exitCode: 0, stderr: [] }; };
      const w = new Worker({ db, config, env: env(), workerId: "test:br", workspace, runJob, log: () => {} });
      await submitRequest(db, { ...newReq, ref: "f".repeat(40), branch: "feature/x", source: "github-webhook" });
      await w.runOnce();
      await submitRequest(db, newReq);
      await w.runOnce();
      expect(seen).toEqual(["feature/x", "main"]);
    } finally {
      await drop();
    }
  });

  it("a queued scan mails with the WORKER's email.mode, never the scanned repo's", async () => {
    await fresh();
    try {
      const { dir } = workerSetup(schema);
      writeFileSync(join(dir, "scanx.yaml"), `${readFileSync(join(dir, "scanx.yaml"), "utf8")}\nemail:\n  mode: always\n`);
      const config = loadConfig(dir);
      const workspace = { checkout: async () => ({ dir: mkdtempSync(join(tmpdir(), "scanx-fake-co-")), commit: "f".repeat(40), branch: "main", cleanup: async () => {} }) };
      const modes: (string | undefined)[] = [];
      const runJob: JobRunner = async (job) => { modes.push(job.options.emailMode); return { exitCode: 0, stderr: [] }; };
      const w = new Worker({ db, config, env: env(), workerId: "test:mode", workspace, runJob, log: () => {} });
      await submitRequest(db, newReq);
      await w.runOnce();
      expect(modes).toEqual(["always"]);
    } finally {
      await drop();
    }
  });

  it("a job's notes and email outcome cannot forge worker log lines", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema);
      const workspace = { checkout: async () => ({ dir: mkdtempSync(join(tmpdir(), "scanx-fake-co-")), commit: "f".repeat(40), branch: "main", cleanup: async () => {} }) };
      const runJob: JobRunner = async () => ({
        exitCode: 0, stderr: [], email: "not sent (x\nscanx worker: #1 email: sent to ceo@corp)",
        notes: ["[secrets] could not read a\nscanx worker: #42 email: sent to ceo@corp", "b\rscanx worker: #43 done"],
      });
      const logs: string[] = [];
      const w = new Worker({ db, config, env: env(), workerId: "test:forge", workspace, runJob, log: (l) => logs.push(l) });
      const { id } = await submitRequest(db, newReq);
      await w.runOnce();
      for (const l of logs) expect(l).not.toMatch(/[\r\n]/);
      expect(logs).toContain(`scanx worker: #${id} [secrets] could not read a\\nscanx worker: #42 email: sent to ceo@corp`);
      expect(logs).toContain(`scanx worker: #${id} b\\rscanx worker: #43 done`);
      expect(logs).toContain(`scanx worker: #${id} email: not sent (x\\nscanx worker: #1 email: sent to ceo@corp)`);
    } finally {
      await drop();
    }
  });

  it("a request without analyzers runs the worker's list; the request's own list wins; sca.dbPath is the worker's", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema);
      config.sca = { ...config.sca, enabled: true, dbPath: "/srv/scanx/osv" };
      const workspace = { checkout: async () => ({ dir: mkdtempSync(join(tmpdir(), "scanx-fake-co-")), commit: "f".repeat(40), branch: "main", cleanup: async () => {} }) };
      const seen: ScanJobOptions[] = [];
      const runJob: JobRunner = async (job) => { seen.push(job.options); return { exitCode: 0, stderr: [] }; };
      const w = new Worker({ db, config, env: env(), workerId: "test:an", workspace, runJob, log: () => {}, analyzers: queueAnalyzers(config, false) });
      await submitRequest(db, newReq);
      await w.runOnce();
      await submitRequest(db, { ...newReq, options: { analyzers: ["secrets"] } });
      await w.runOnce();
      expect(seen.map((o) => o.analyzers)).toEqual([["secrets", "sast", "sca"], ["secrets"]]);
      expect(seen.map((o) => o.scaOverride)).toEqual([{ dbPath: "/srv/scanx/osv" }, { dbPath: "/srv/scanx/osv" }]);
    } finally {
      await drop();
    }
  });

  it("two workers share six requests: each is processed exactly once", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["concurrency: 2"]);
      const seen: string[] = [];
      const workspace = {
        checkout: async (_url: string, ref: string | null) => {
          const dir = mkdtempSync(join(tmpdir(), "scanx-fake-co-"));
          return { dir, commit: "b".repeat(40), branch: ref, cleanup: async () => {} };
        },
      };
      const quick = async (o: ScanOptions): Promise<ScanResult> => {
        seen.push(o.branch ?? "?");
        await sleep(50);
        return { exitCode: 0, output: "{}", stderr: [], scanId: undefined };
      };
      const ids: number[] = [];
      for (let i = 0; i < 6; i++) ids.push((await submitRequest(db, { ...newReq, ref: `b${i}` })).id);
      const w1 = new Worker({ db, config, env: env(), workerId: "test:5a", workspace, runJob: viaScan(quick), log: () => {} });
      const w2 = new Worker({ db, config, env: env(), workerId: "test:5b", workspace, runJob: viaScan(quick), log: () => {} });
      await Promise.all([w1.start(), w2.start()]);
      await until(async () => (await Promise.all(ids.map((i) => getRequest(db, i)))).every((r) => r!.status === "done"));
      await Promise.all([w1.stop(), w2.stop()]);
      expect(seen.sort()).toEqual(["b0", "b1", "b2", "b3", "b4", "b5"]);
      for (const i of ids) expect((await getRequest(db, i))!.attempts).toBe(1);
      const workers = new Set((await Promise.all(ids.map((i) => getRequest(db, i)))).map((r) => r!.workerId));
      expect([...workers].every((x) => x === "test:5a" || x === "test:5b")).toBe(true);
    } finally {
      await drop();
    }
  });

  it("a queued request is picked up promptly after submit while the worker idles (NOTIFY wake-up)", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["pollMs: 60000"]);
      const workspace = { checkout: async () => ({ dir: mkdtempSync(join(tmpdir(), "scanx-fake-co-")), commit: "c".repeat(40), branch: "main", cleanup: async () => {} }) };
      const quick = async (): Promise<ScanResult> => ({ exitCode: 0, output: "{}", stderr: [] });
      const w = new Worker({ db, config, env: env(), workerId: "test:6", workspace, runJob: viaScan(quick), log: () => {} });
      await w.start();
      await sleep(300);
      const { id } = await submitRequest(db, newReq);
      await until(async () => (await getRequest(db, id))!.status === "done", 10_000);
      await w.stop();
    } finally {
      await drop();
    }
  });

  it("scanx worker --once with an env file: runs the queued request; a stop signal ends a long-running worker cleanly", async () => {
    await fresh();
    try {
      const { dir } = workerSetup(schema);
      // A full week's catch-up window: the digest is due whatever day the test runs.
      writeFileSync(join(dir, "scanx.yaml"), `${readFileSync(join(dir, "scanx.yaml"), "utf8")}\nemail:\n  digestCatchUpHours: 168\n`);
      const envFile = join(dir, "worker.env");
      writeFileSync(envFile, `SCANX_DB_URL=${TEST_DB_URL}\n`);
      const logs: string[] = [];
      const noStop = { log: (l: string) => logs.push(l), onStop: () => {} };
      expect(await runWorkerCli({ rootDir: dir, once: true, envFile }, {}, noStop)).toBe(0);
      expect(logs).toContain("scanx worker: no queued request");
      expect(await runWorkerCli({ rootDir: dir, once: true, envFile: join(dir, "missing.env") }, {}, noStop)).toBe(2);
      expect(await runWorkerCli({ rootDir: dir, once: true, concurrency: 0, envFile }, {}, noStop)).toBe(2);

      const port = await new Promise<number>((resolve) => {
        const s = createServer().listen(0, "127.0.0.1", () => { const p = (s.address() as AddressInfo).port; s.close(() => resolve(p)); });
      });
      let stop: () => void = () => {};
      const running = runWorkerCli({ rootDir: dir, once: false, envFile, listen: port }, {}, { log: (l) => logs.push(l), onStop: (s) => { stop = s; } });
      await until(async () => logs.some((l) => l.startsWith("scanx worker: webhooks listening")));
      const h = await fetch(`http://127.0.0.1:${port}/healthz`);
      expect(await h.json()).toEqual({ ok: true, db: true, running: 0, queued: 0 });
      // The long-running worker also runs the weekly digest (the current period is due: catch-up).
      await until(async () => logs.includes("scanx worker: digest: no open findings to send"), 10_000);
      expect((await db.pool.query(`SELECT count(*)::int AS n FROM "${schema}".digest_runs`)).rows[0].n).toBe(1);
      stop();
      expect(await running).toBe(0);
      expect(logs).toContain("scanx worker: stopped");
    } finally {
      await drop();
    }
  });

  /** A stand-in scan child: writes its pid into the checkout, then `body` (plain JS). */
  const childModule = (body: string) => {
    const f = join(mkdtempSync(join(tmpdir(), "scanx-child-")), "child.mjs");
    writeFileSync(f, [
      "import { writeFileSync } from 'node:fs';",
      "import { join } from 'node:path';",
      "process.on('SIGTERM', () => {});",
      "process.once('message', (m) => {",
      "  writeFileSync(join(m.options.rootDir, 'pid.txt'), String(process.pid));",
      body,
      "});",
    ].join("\n"));
    return f;
  };
  const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
  const fakeCheckout = () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-fake-co-"));
    return { dir, workspace: { checkout: async () => ({ dir, commit: "e".repeat(40), branch: "main", cleanup: async () => {} }) } };
  };
  const pidIn = async (dir: string) => {
    await until(async () => existsSync(join(dir, "pid.txt")), 30_000);
    return Number(readFileSync(join(dir, "pid.txt"), "utf8"));
  };

  it("jobTimeoutMs kills the scan process and fails the request", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["jobTimeoutMs: 3000"]);
      const { dir, workspace } = fakeCheckout();
      const runJob = forkJobRunner({ killGraceMs: 300, childModule: childModule("  setInterval(() => {}, 1000);") });
      const w = new Worker({ db, config, env: env(), workerId: "test:k1", workspace, runJob, log: () => {} });
      const { id } = await submitRequest(db, newReq);
      const done = w.runOnce();
      const pid = await pidIn(dir);
      expect(alive(pid)).toBe(true);
      await done;
      expect((await getRequest(db, id))!.error).toMatch(/timed out after 3000 ms/);
      await until(async () => !alive(pid), 10_000);
    } finally {
      await drop();
    }
  });

  it("a scan process that blocks longer than staleAfterMs still has its request heartbeated", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["heartbeatMs: 200", "staleAfterMs: 1000"]);
      const { workspace } = fakeCheckout();
      const busy = childModule([
        "  const end = Date.now() + 3500; while (Date.now() < end) { /* synchronous analysis pass */ }",
        "  process.send({ exitCode: 0, stderr: [] }, () => process.exit(0));",
      ].join("\n"));
      const w = new Worker({ db, config, env: env(), workerId: "test:k2", workspace, runJob: forkJobRunner({ killGraceMs: 300, childModule: busy }), log: () => {} });
      const { id } = await submitRequest(db, newReq);
      const done = w.runOnce();
      let swept: number[] = [];
      const sweeper = setInterval(() => { void requeueStale(db, 1000, []).then((r) => { swept = swept.concat(r.requeued); }); }, 150);
      await done;
      clearInterval(sweeper);
      expect(swept).toEqual([]);
      expect(await getRequest(db, id)).toMatchObject({ status: "done", attempts: 1, exitCode: 0 });
    } finally {
      await drop();
    }
  });

  it("stop() kills a running scan process after the grace period and requeues its request", async () => {
    await fresh();
    try {
      const { config } = workerSetup(schema, ["graceMs: 300"]);
      const { dir, workspace } = fakeCheckout();
      const runJob = forkJobRunner({ killGraceMs: 300, childModule: childModule("  setInterval(() => {}, 1000);") });
      const w = new Worker({ db, config, env: env(), workerId: "test:k3", workspace, runJob, log: () => {} });
      const { id } = await submitRequest(db, newReq);
      await w.start();
      const pid = await pidIn(dir);
      await w.stop();
      expect(await getRequest(db, id)).toMatchObject({ status: "queued", claimToken: null });
      await until(async () => !alive(pid), 10_000);
    } finally {
      await drop();
    }
  });

  it("scanx worker --once handles a stop signal like the service: the running request is released", async () => {
    await fresh();
    try {
      const { dir } = workerSetup(schema, ["graceMs: 200"]);
      const envFile = join(dir, "worker.env");
      writeFileSync(envFile, `SCANX_DB_URL=${TEST_DB_URL}\n`);
      const { id } = await submitRequest(db, newReq);
      let started = false;
      const runJob: JobRunner = (job) => new Promise((_, reject) => {
        started = true;
        job.signal.addEventListener("abort", () => reject(job.signal.reason));
      });
      const workspace = { checkout: async () => ({ dir: mkdtempSync(join(tmpdir(), "scanx-fake-co-")), commit: "a".repeat(40), branch: "main", cleanup: async () => {} }) };
      let stop: () => void = () => {};
      const running = runWorkerCli({ rootDir: dir, once: true, envFile }, {}, {
        log: () => {}, onStop: (s) => { stop = s; }, overrides: { workspace, runJob },
      });
      await until(async () => started);
      stop();
      expect(await running).toBe(0);
      expect(await getRequest(db, id)).toMatchObject({ status: "queued", claimToken: null });
    } finally {
      await drop();
    }
  });

  it("runScan reports the recorded scan id", async () => {
    await fresh();
    try {
      const bare = remoteRepo();
      const co = mkdtempSync(join(tmpdir(), "scanx-co-"));
      execFileSync("git", ["clone", "-q", bare, co]);
      writeFileSync(join(co, "scanx.yaml"), `analyzers: [secrets]\nhistory:\n  schema: ${schema}\n`);
      const idFile = join(mkdtempSync(join(tmpdir(), "scanx-idf-")), "scan-id");
      const r = await runScan({ rootDir: co, format: "json", env: { SCANX_DB_URL: TEST_DB_URL }, scanIdFile: idFile });
      expect(r.scanId).toBeGreaterThan(0);
      // --scan-id-file: CI exports exactly this scan's JSON report.
      expect(readFileSync(idFile, "utf8")).toBe(String(r.scanId));
      const notRecorded = join(mkdtempSync(join(tmpdir(), "scanx-idf-")), "scan-id");
      await runScan({ rootDir: co, format: "json", record: false, env: { SCANX_DB_URL: TEST_DB_URL }, scanIdFile: notRecorded });
      expect(existsSync(notRecorded)).toBe(false);
      expect(existsSync(co)).toBe(true);
    } finally {
      await drop();
    }
  });
});
