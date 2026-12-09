import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SMTPServer } from "smtp-server";
import pg from "pg";
import { runScan, type ScanOptions } from "@scanx-sec/cli";

/** email.mode new-only against a local SMTP server (no network) and real PostgreSQL (SCANX_TEST_DB_URL). */
interface Received { to: string[]; raw: string }
let server: SMTPServer;
let port: number;
const inbox: Received[] = [];

beforeAll(async () => {
  server = new SMTPServer({
    hideSTARTTLS: true, authOptional: true, allowInsecureAuth: true, logger: false,
    onData(stream, session, cb) {
      const chunks: Buffer[] = [];
      stream.on("data", (c: Buffer) => chunks.push(c));
      stream.on("end", () => {
        inbox.push({ to: session.envelope.rcptTo.map((r) => r.address), raw: Buffer.concat(chunks).toString("latin1") });
        cb();
      });
    },
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.server.address() as AddressInfo).port;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;
const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });
const schemaName = () => `scanx_newonly_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;

function repo(schema: string, mode?: string): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-newonly-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
  writeFileSync(join(root, "scanx.yaml"), ["analyzers: [secrets]", "history:", `  schema: ${schema}`,
    ...(mode ? ["email:", `  mode: ${mode}`] : [])].join("\n"));
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.name", "Ada Committer");
  git(root, "config", "user.email", "ada@example.test");
  git(root, "config", "commit.gpgsign", "false");
  git(root, "add", ".");
  git(root, "commit", "-q", "-m", "init");
  return root;
}
const env = () => ({
  SCANX_DB_URL: TEST_DB_URL, SCANX_SMTP_HOST: "127.0.0.1", SCANX_SMTP_PORT: String(port), SCANX_SMTP_TLS: "off",
  SCANX_SMTP_FROM: "scanx@example.test",
});
const scan = (root: string, extra: Partial<ScanOptions> = {}) => runScan({ rootDir: root, format: "json", email: true, env: env(), ...extra });
const subject = (raw: string) => /^Subject: (.*)$/m.exec(raw)?.[1] ?? "";
const dropSchema = async (schema: string) => {
  const c = new pg.Client({ connectionString: TEST_DB_URL });
  await c.connect();
  try { await c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await c.end(); }
};

describeDb("email.mode new-only (default)", { timeout: 120000 }, () => {
  it("first scan mails every finding as new; an identical scan mails nothing; a new finding mails only that one first", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema);
      let before = inbox.length;
      const first = await scan(root);
      expect(first.stderr).toContain("scanx: report emailed to ada@example.test");
      expect(inbox.length).toBe(before + 1);
      expect(subject(inbox[before]!.raw)).toMatch(/^scanx: 1 new finding in .* \(main @ [0-9a-f]{8}\)$/);

      before = inbox.length;
      const second = await scan(root, { requireEmail: true });
      expect(inbox.length).toBe(before);
      expect(second.stderr).toContain(`scanx: report not emailed: no new findings since scan #${first.scanId}`);
      expect(second.exitCode).toBe(1); // the finding's own gate; not emailing is not a --require-email failure

      writeFileSync(join(root, "src", "b.ts"), 'const j = "AKIAZXCVBNMLKJHGFDSA";\n');
      git(root, "add", ".");
      git(root, "commit", "-q", "-m", "b");
      before = inbox.length;
      await scan(root);
      expect(inbox.length).toBe(before + 1);
      const raw = inbox[before]!.raw;
      expect(subject(raw)).toMatch(/^scanx: 1 new finding in /);
      expect(raw).toMatch(/New findings \(1\):\r?\n {2}\S+ secrets-aws-access-key src\/b\.ts:1/);
    } finally {
      await dropSchema(schema);
    }
  });

  it("a first scan with no findings mails nothing", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema);
      writeFileSync(join(root, "src", "a.ts"), "const k = 1;\n");
      const before = inbox.length;
      const r = await scan(root);
      expect(inbox.length).toBe(before);
      expect(r.stderr).toContain("scanx: report not emailed: no findings in the first recorded scan of this branch");
    } finally {
      await dropSchema(schema);
    }
  });

  it("history off: cannot know what is new, so the full report is mailed with a note", async () => {
    const root = repo(schemaName());
    const before = inbox.length;
    const r = await runScan({ rootDir: root, format: "json", email: true, env: { ...env(), SCANX_HISTORY: "off" } });
    expect(inbox.length).toBe(before + 1);
    expect(subject(inbox[before]!.raw)).toMatch(/^scanx scan report: /);
    expect(r.stderr).toContain("scanx: email.mode new-only: scan history unavailable, emailing the full report (cannot tell what is new)");
  });

  it("email.mode always mails every scan with the full-report subject", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema, "always");
      const before = inbox.length;
      await scan(root);
      await scan(root);
      expect(inbox.length).toBe(before + 2);
      expect(subject(inbox[before + 1]!.raw)).toMatch(/^scanx scan report: /);
    } finally {
      await dropSchema(schema);
    }
  });

  it("the emailMode option wins over the repo config (queued scans use the worker's mode)", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema, "always");
      await scan(root, { emailMode: "new-only" });
      const before = inbox.length;
      const r = await scan(root, { emailMode: "new-only" });
      expect(inbox.length).toBe(before);
      expect(r.stderr.some((l) => l.startsWith("scanx: report not emailed: no new findings since scan #"))).toBe(true);
      const schema2 = schemaName();
      try {
        const root2 = repo(schema2); // repo default: new-only
        await scan(root2, { emailMode: "always" });
        const b2 = inbox.length;
        await scan(root2, { emailMode: "always" });
        expect(inbox.length).toBe(b2 + 1);
      } finally {
        await dropSchema(schema2);
      }
    } finally {
      await dropSchema(schema);
    }
  });
});
