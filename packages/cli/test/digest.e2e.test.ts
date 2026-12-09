import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SMTPServer } from "smtp-server";
import type { Finding } from "@scanx-sec/core";
import type { ScanReport } from "@scanx-sec/reporters";
import { closeDb, migrate, openDb, recordScan, type Db } from "@scanx-sec/history";
import { buildDigests, parseSince } from "../src/digest.js";
import { runDigestCli } from "../src/commands/digest.js";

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

describe("parseSince", () => {
  it("reads days, hours and minutes; rejects anything else", () => {
    expect(parseSince("7d")).toBe(7 * 86_400_000);
    expect(parseSince("36h")).toBe(36 * 3_600_000);
    expect(parseSince("90m")).toBe(90 * 60_000);
    for (const bad of ["", "7", "d", "-1d", "0d", "1.5d", "7w"]) expect(parseSince(bad)).toBeNull();
  });
});

describe("buildDigests", () => {
  const f = (who: string | null, n: number, severity: Finding["severity"], project = "acme/app") => ({
    projectKey: project, branch: "main", fingerprint: `fp${n}`, ruleId: `r${n}`, severity, message: `m${n}`, file: `f${n}.ts`,
    startLine: n, firstSeenScanId: 1, ownerEmail: who, ownerName: who,
  });
  const o = { skipRecipients: ["noreply@*"], allowedDomains: [] as string[], since: new Date("2026-09-23T00:00:00Z"), now: new Date("2026-09-30T00:00:00Z"), scanxVersion: "0.1.0" };

  it("one mail per person, grouped by project, most severe first; the same address in any case is one person", () => {
    const { mails } = buildDigests([f("ada@x.test", 1, "low"), f("Ada@X.test", 2, "critical"), f("ada@x.test", 3, "high", "acme/other"), f("bob@x.test", 4, "medium")], o);
    expect(mails.map((m) => m.to)).toEqual(["ada@x.test", "bob@x.test"]);
    const ada = mails[0]!;
    expect(ada.count).toBe(3);
    expect(ada.subject).toBe("scanx weekly digest: 3 open findings in 2 projects");
    const lines = ada.text.split("\n");
    const app = lines.indexOf("acme/app (main)");
    expect(lines.slice(app + 1, app + 3)).toEqual(["  CRITICAL r2 f2.ts:2  m2", "  LOW r1 f1.ts:1  m1"]);
    expect(lines).toContain("acme/other (main)");
    const json = JSON.parse(ada.json);
    expect(json).toMatchObject({ version: "1", recipient: "ada@x.test", since: "2026-09-23T00:00:00.000Z" });
    expect(json.projects.map((p: { project: string }) => p.project)).toEqual(["acme/app", "acme/other"]);
    expect(json.projects[0].findings[0]).toMatchObject({ fingerprint: "fp2", severity: "critical", ruleId: "r2", file: "f2.ts", startLine: 2 });
    expect(mails[1]!.subject).toBe("scanx weekly digest: 1 open finding in 1 project");
  });

  it("skips unknown owners, no-reply addresses and addresses outside the allowed domains, saying why", () => {
    const { mails, skipped } = buildDigests(
      [f(null, 1, "high"), f("noreply@x.test", 2, "high"), f("eve@evil.test", 3, "high"), f("ada@x.test", 4, "high")],
      { ...o, allowedDomains: ["x.test"] },
    );
    expect(mails.map((m) => m.to)).toEqual(["ada@x.test"]);
    expect(skipped).toEqual([
      "1 open finding has no committer email",
      "eve@evil.test: outside queue.allowedEmailDomains",
      "noreply@x.test: no-reply address (matches 'noreply@*')",
    ]);
  });

  it("a no-reply committer's findings go to the author of that scan's commit", () => {
    const { mails, skipped } = buildDigests([
      { ...f("noreply@x.test", 1, "high"), authorEmail: "bob@x.test" },
      { ...f("noreply@x.test", 2, "high"), authorEmail: "noreply@y.test" },
      { ...f("ada@x.test", 3, "high"), authorEmail: "bob@x.test" },
    ], o);
    expect(mails.map((m) => [m.to, m.count])).toEqual([["ada@x.test", 1], ["bob@x.test", 1]]);
    expect(skipped).toEqual(["noreply@x.test: no-reply address (matches 'noreply@*')"]);
  });

  it("only: restricts the run to one person's digest", () => {
    const { mails } = buildDigests([f("ada@x.test", 1, "high"), f("bob@x.test", 2, "high")], { ...o, only: "BOB@x.test" });
    expect(mails.map((m) => m.to)).toEqual(["bob@x.test"]);
  });
});

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

const finding = (n: number, severity: Finding["severity"]): Finding => ({
  ruleId: `r${n}`, analyzer: "secrets", severity, message: `m${n}`, file: `f${n}.ts`, startLine: n, endLine: n, fingerprint: `fp${n}`,
});
const report = (findings: Finding[]): ScanReport => ({
  findings, summary: { filesScanned: 1, filesSkipped: 0, filesErrored: 0, durationMs: 1, warnings: [], analyzerStatus: { secrets: "ok" } },
  stats: { suppressed: 0, baselined: 0, deduped: 0, disabledByConfig: 0 }, failed: false, failOn: "high", degraded: false, exitCode: 0,
});
async function record(db: Db, who: string, findings: Finding[], branch = "main"): Promise<void> {
  const at = new Date();
  await recordScan(db, report(findings), {
    projectKey: "acme/app", projectName: "acme/app", repoId: null, rootCommit: null, remoteUrl: null, branch, commitSha: "a".repeat(40),
    commitTime: null, committerName: who.split("@")[0]!, committerEmail: who, authorName: null, authorEmail: null, dirty: false, mainBranch: "main",
  }, { startedAt: at, finishedAt: at, scanxVersion: "0.1.0", rulesHash: null, analyzers: ["secrets"] });
}

describeDb("scanx digest (PostgreSQL + fake SMTP)", { timeout: 60000 }, () => {
  it("mails each committer their own open findings; --dry-run sends nothing; --to restricts to one person", async () => {
    const schema = `scanx_digest_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const dir = mkdtempSync(join(tmpdir(), "scanx-digest-"));
    writeFileSync(join(dir, "scanx.yaml"), `history:\n  schema: ${schema}\n`);
    const db = openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });
    const env = { SCANX_DB_URL: TEST_DB_URL, SCANX_SMTP_HOST: "127.0.0.1", SCANX_SMTP_PORT: String(port), SCANX_SMTP_TLS: "off", SCANX_SMTP_FROM: "scanx@example.test" };
    try {
      await migrate(db);
      await record(db, "ada@example.test", [finding(1, "low"), finding(2, "critical")]);
      await record(db, "bob@example.test", [finding(1, "low"), finding(2, "critical"), finding(3, "high")]);
      await record(db, "noreply@example.test", [finding(7, "high")], "bot");

      let before = inbox.length;
      const dry = await runDigestCli({ rootDir: dir, dryRun: true }, env);
      expect(dry.exitCode).toBe(0);
      expect(inbox.length).toBe(before);
      expect(dry.output).toContain("would email ada@example.test: scanx weekly digest: 2 open findings in 1 project");
      expect(dry.output).toContain("skipped noreply@example.test: no-reply address");

      const r = await runDigestCli({ rootDir: dir, dryRun: false }, env);
      expect(r.exitCode).toBe(0);
      expect(inbox.length).toBe(before + 2);
      const got = inbox.slice(before);
      const ada = got.find((m) => m.to[0] === "ada@example.test")!;
      const bob = got.find((m) => m.to[0] === "bob@example.test")!;
      expect(ada.raw).toMatch(/CRITICAL r2 f2\.ts:2 {2}m2\r?\n {2}LOW r1 f1\.ts:1/);
      expect(ada.raw).not.toContain("r3 f3.ts");
      expect(bob.raw).toContain("HIGH r3 f3.ts:3");
      expect(bob.raw).not.toContain("r1 f1.ts");
      expect(ada.raw).toMatch(/Content-Type: application\/json; name=scanx-digest\.json/);
      expect(r.output).toContain("digest emailed to ada@example.test (2 findings)");

      before = inbox.length;
      const one = await runDigestCli({ rootDir: dir, dryRun: false, to: "bob@example.test" }, env);
      expect(one.exitCode).toBe(0);
      expect(inbox.slice(before).map((m) => m.to[0])).toEqual(["bob@example.test"]);

      expect((await runDigestCli({ rootDir: dir, dryRun: true, since: "soon" }, env)).exitCode).toBe(1);
      const noSmtp = await runDigestCli({ rootDir: dir, dryRun: false }, { SCANX_DB_URL: TEST_DB_URL });
      expect(noSmtp.exitCode).toBe(2);
      expect(noSmtp.output).toMatch(/SMTP is not configured/);
    } finally {
      await db.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await closeDb(db);
    }
  });
});
