import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SMTPServer } from "smtp-server";
import { newOnlyPlan, runScan } from "@scanx-sec/cli";

interface Received { from: string; to: string[]; raw: string; user?: string; password?: string }

/** A local SMTP server that accepts one login and records every message. */
let server: SMTPServer;
let port: number;
const inbox: Received[] = [];

beforeAll(async () => {
  let login: { user?: string; password?: string } = {};
  server = new SMTPServer({
    hideSTARTTLS: true, authOptional: true, allowInsecureAuth: true, logger: false,
    onAuth(auth, _session, cb) {
      login = { user: auth.username, password: auth.password };
      cb(null, { user: auth.username });
    },
    onData(stream, session, cb) {
      const chunks: Buffer[] = [];
      stream.on("data", (c: Buffer) => chunks.push(c));
      stream.on("end", () => {
        inbox.push({
          from: session.envelope.mailFrom ? session.envelope.mailFrom.address : "",
          to: session.envelope.rcptTo.map((r) => r.address),
          raw: Buffer.concat(chunks).toString("latin1"),
          ...login,
        });
        cb();
      });
    },
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.server.address() as AddressInfo).port;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

/** The decoded JSON of the MIME part whose file name ends with `ext`. */
function attachment(raw: string, ext: string): unknown {
  const part = raw.split(/\r?\n--/).find((p) => new RegExp(`name=\\S*${ext.replace(".", "\\.")}`).test(p));
  if (!part) throw new Error(`no ${ext} attachment`);
  const body = part.split(/\r?\n\r?\n/).slice(1).join("").replace(/\s+/g, "");
  return JSON.parse(Buffer.from(body, "base64").toString("utf8"));
}

const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });
function repo(committerEmail: string, authorEmail?: string): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-mail-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
  writeFileSync(join(root, "scanx.yaml"), "analyzers: [secrets]\n");
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.name", "Ada Committer");
  git(root, "config", "user.email", committerEmail);
  git(root, "config", "commit.gpgsign", "false");
  git(root, "add", ".");
  git(root, "commit", "-q", "-m", "init", ...(authorEmail ? [`--author=Bob Author <${authorEmail}>`] : []));
  return root;
}
const smtpEnv = () => ({
  SCANX_HISTORY: "off", SCANX_SMTP_HOST: "127.0.0.1", SCANX_SMTP_PORT: String(port), SCANX_SMTP_TLS: "off",
  SCANX_SMTP_USER: "relay-user", SCANX_SMTP_PASSWORD: "s3cret-pass", SCANX_SMTP_FROM: "Support@example.test",
});

describe("scan --email", { timeout: 60000 }, () => {
  it("mails the PDF report to the committer; the console report and exit code are unchanged", async () => {
    const root = repo("ada@example.test");
    const before = inbox.length;
    const r = await runScan({ rootDir: root, email: true, env: smtpEnv() });
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain("secrets-aws-access-key");
    expect(r.stderr).toContain("scanx: report emailed to ada@example.test");
    const mail = inbox[before]!;
    expect(mail.to).toEqual(["ada@example.test"]);
    expect(mail.from).toBe("Support@example.test");
    expect(mail).toMatchObject({ user: "relay-user", password: "s3cret-pass" });
    expect(mail.raw).toMatch(/Subject: scanx scan report: .* - Failed/);
    expect(mail.raw).toMatch(/Content-Type: application\/pdf; name=.*-scan-report\.pdf/);
    expect(mail.raw).toContain("JVBERi0"); // base64 of "%PDF-"
    expect(mail.raw).toMatch(/Content-Type: application\/json; name=.*-scan-report\.json/);
    expect(attachment(mail.raw, ".json")).toMatchObject({ version: "1", findings: [{ ruleId: "secrets-aws-access-key" }] });
  });

  it("names the attachment after --output when a PDF is also written", async () => {
    const root = repo("ada@example.test");
    const before = inbox.length;
    const out = join(mkdtempSync(join(tmpdir(), "scanx-mail-out-")), "weekly.pdf");
    const r = await runScan({ rootDir: root, format: "pdf", output: out, email: true, env: smtpEnv() });
    expect(r.output).toBe(`scanx: PDF report written to ${out}`);
    expect(inbox[before]!.raw).toContain('name=weekly.pdf');
    expect(inbox[before]!.raw).toContain('name=weekly.json');
  });

  it("never mails a no-reply committer (a bot co-author address)", async () => {
    const root = repo("noreply@example.com");
    const before = inbox.length;
    const r = await runScan({ rootDir: root, email: true, env: smtpEnv() });
    expect(r.exitCode).toBe(1);
    expect(inbox.length).toBe(before);
    expect(r.stderr).toContain(
      "scanx: report not emailed: committer noreply@example.com is a no-reply address (matches 'noreply@*'); use --email-to <address>",
    );
  });

  it("a no-reply committer (GitHub web UI) falls back to the commit's author", async () => {
    const root = repo("noreply@github.com", "bob@example.test");
    const before = inbox.length;
    const r = await runScan({ rootDir: root, email: true, env: smtpEnv() });
    expect(r.stderr).toContain("scanx: report emailed to bob@example.test");
    expect(inbox[before]!.to).toEqual(["bob@example.test"]);
    expect(r.email?.outcome).toBe("sent to bob@example.test");
    // Every email line (here also new-only's "history unavailable" note), so the worker can tell them from other notes.
    expect(r.email?.stderr).toEqual(r.stderr.filter((l) => /email/.test(l)));
    expect(r.email?.stderr).toContain("scanx: report emailed to bob@example.test");
  });

  it("a real committer is mailed, not the author", async () => {
    const root = repo("ada@example.test", "bob@example.test");
    const before = inbox.length;
    const r = await runScan({ rootDir: root, email: true, env: smtpEnv() });
    expect(r.stderr).toContain("scanx: report emailed to ada@example.test");
    expect(inbox[before]!.to).toEqual(["ada@example.test"]);
  });

  it("both no-reply: nobody is mailed", async () => {
    const root = repo("noreply@github.com", "noreply@example.com");
    const before = inbox.length;
    const r = await runScan({ rootDir: root, email: true, env: smtpEnv() });
    expect(inbox.length).toBe(before);
    expect(r.stderr.some((l) => /^scanx: report not emailed: committer noreply@github\.com .* and so is author noreply@example.com/.test(l))).toBe(true);
  });

  it("the allowed-domain check applies to the author it fell back to", async () => {
    const root = repo("noreply@github.com", "bob@elsewhere.test");
    const before = inbox.length;
    const r = await runScan({ rootDir: root, email: true, emailDomains: ["example.test"], env: smtpEnv() });
    expect(inbox.length).toBe(before);
    expect(r.stderr).toContain(
      "scanx: report not emailed: bob@elsewhere.test is outside the allowed email domains (queue.allowedEmailDomains)",
    );
    expect(r.email?.outcome).toBe("not sent (bob@elsewhere.test is outside the allowed email domains)");
  });

  it("new-only with nothing new: the outcome says why nothing was sent", () => {
    const plan = newOnlyPlan("new-only", [], { previousScanId: 12, newFingerprints: [], fixed: [] });
    expect(plan).toMatchObject({ send: false, reason: "no new findings since scan #12" });
  });

  it("--email-to sends to the given address instead", async () => {
    const root = repo("noreply@example.com");
    const before = inbox.length;
    const r = await runScan({ rootDir: root, email: true, emailTo: "lead@example.test", env: smtpEnv() });
    expect(r.stderr).toContain("scanx: report emailed to lead@example.test");
    expect(inbox[before]!.to).toEqual(["lead@example.test"]);
  });

  it("an unreachable SMTP server is a warning without the password; --require-email makes it exit 2", async () => {
    const root = repo("ada@example.test");
    const env = { ...smtpEnv(), SCANX_SMTP_PORT: "1" };
    const warn = await runScan({ rootDir: root, email: true, env });
    expect(warn.exitCode).toBe(1);
    const line = warn.stderr.find((l) => l.startsWith("scanx: report not emailed:"));
    expect(line).toMatch(/\(127\.0\.0\.1:1\)$/);
    expect(line).not.toContain("s3cret-pass");
    const strict = await runScan({ rootDir: root, email: true, requireEmail: true, env });
    expect(strict.exitCode).toBe(2);
  });

  it("SMTP not configured: says which variables are missing", async () => {
    const root = repo("ada@example.test");
    const r = await runScan({ rootDir: root, email: true, env: { SCANX_HISTORY: "off" } });
    expect(r.stderr).toContain("scanx: report not emailed: SMTP is not configured: set SCANX_SMTP_HOST, SCANX_SMTP_FROM");
  });
});

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

describeDb("history export --email", { timeout: 60000 }, () => {
  it("mails a recorded scan's PDF to its committer and keeps the export output", async () => {
    const { runHistory } = await import("../src/commands/history.js");
    const pg = (await import("pg")).default;
    const schema = `scanx_mail_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const env = { ...smtpEnv(), SCANX_HISTORY: undefined, SCANX_DB_URL: TEST_DB_URL };
    try {
      const root = repo("ada@example.test");
      writeFileSync(join(root, "scanx.yaml"), `analyzers: [secrets]\nhistory:\n  schema: ${schema}\n  project: acme/app\n`);
      await runScan({ rootDir: root, format: "json", env });
      const before = inbox.length;
      const r = await runHistory("export", { rootDir: root, format: "json", ref: "latest", email: true }, env);
      expect(r.exitCode).toBe(0);
      expect(JSON.parse(r.output).version).toBe("1");
      expect(r.stderr).toEqual(["scanx: report emailed to ada@example.test"]);
      expect(inbox[before]!.to).toEqual(["ada@example.test"]);
      expect(inbox[before]!.raw).toContain("name=app-scan-report.pdf");
      expect(inbox[before]!.raw).toContain("name=app-scan-report.json");
    } finally {
      const c = new pg.Client({ connectionString: TEST_DB_URL });
      await c.connect();
      try { await c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await c.end(); }
    }
  });
});
