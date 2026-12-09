import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { approveTriage, claimDigestPeriod, claimNext, closeDb, completeRequest, migrate, openDb, revokeTriage, setTriage } from "@scanx-sec/history";
import { runScan } from "@scanx-sec/cli";
import { runQueue } from "../src/commands/queue.js";

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

/** The test database URL, with every statement run as `role` (SET ROLE at connect: no password needed). */
const asRole = (role: string) => `${TEST_DB_URL}${TEST_DB_URL!.includes("?") ? "&" : "?"}options=-c%20role%3D${role}`;

const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });

describeDb("the documented database roles (docs/operations/scanx-roles.sql)", { timeout: 120_000 }, () => {
  it("CI can record, gate and read triage; the triage role decides; the submitter can only queue; the worker can do both — nothing more", async () => {
    const tag = `${process.pid}_${randomBytes(3).toString("hex")}`;
    const schema = `scanx_roles_${tag}`;
    const roles = { ci: `scanx_ci_${tag}`, worker: `scanx_worker_${tag}`, submit: `scanx_submit_${tag}`, triage: `scanx_triage_${tag}` };
    const admin = new pg.Client({ connectionString: TEST_DB_URL });
    await admin.connect();
    const owner = openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });
    try {
      await migrate(owner);
      for (const r of Object.values(roles)) await admin.query(`CREATE ROLE ${r} NOLOGIN`);
      const sql = readFileSync(fileURLToPath(new URL("../../../docs/operations/scanx-roles.sql", import.meta.url)), "utf8")
        .replace(/\bscanx_ci\b/g, roles.ci).replace(/\bscanx_worker\b/g, roles.worker).replace(/\bscanx_submit\b/g, roles.submit).replace(/\bscanx_triage\b/g, roles.triage)
        .replace(/\bscanx(?=\.)/g, schema).replace(/(SCHEMA )scanx\b/g, `$1${schema}`);
      await admin.query(sql);

      // CI: a recorded scan, twice (the second upserts projects / issues), with the --fail-on-new gate.
      const repo = mkdtempSync(join(tmpdir(), "scanx-roles-"));
      mkdirSync(join(repo, "src"));
      writeFileSync(join(repo, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
      writeFileSync(join(repo, "scanx.yaml"), `analyzers: [secrets]\nhistory:\n  schema: ${schema}\n`);
      git(repo, "init", "-q", "-b", "main");
      git(repo, "-c", "user.name=Ada", "-c", "user.email=ada@example.test", "-c", "commit.gpgsign=false", "add", ".");
      git(repo, "-c", "user.name=Ada", "-c", "user.email=ada@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init");
      const ciEnv = { SCANX_DB_URL: asRole(roles.ci) };
      for (let i = 0; i < 2; i++) {
        const r = await runScan({ rootDir: repo, format: "json", requireHistory: true, failOnNew: true, env: ciEnv });
        expect(r.stderr.filter((l) => /not recorded/.test(l))).toEqual([]);
        expect(r.exitCode).toBe(1);
        expect(r.scanId).toBeGreaterThan(0);
      }
      // Triage (reviewers, or a dashboard's role): decide, approve, revoke; read history; nothing else.
      const tdb = openDb({ connection: { connectionString: asRole(roles.triage) }, schema, connectTimeoutMs: 5000 });
      try {
        const key = String((await tdb.pool.query(`SELECT key FROM "${schema}".projects`)).rows[0].key);
        const fp = String((await tdb.pool.query(`SELECT fingerprint FROM "${schema}".findings LIMIT 1`)).rows[0].fingerprint);
        const base = { projectKey: key, fingerprint: fp, ruleId: "secrets-aws-access-key", reason: "fixture key used by the tests", decidedBy: "ada", source: "sentinel" as const };
        const crit = await setTriage(tdb, { ...base, fingerprint: "other", state: "false_positive", severity: "critical" }, { maxAcceptDays: 90 });
        expect((await approveTriage(tdb, crit.id, "bob")).status).toBe("active");
        expect((await revokeTriage(tdb, crit.id, { reason: "not needed any more", revokedBy: "bob" })).status).toBe("revoked");
        await setTriage(tdb, { ...base, state: "false_positive", severity: "high" }, { maxAcceptDays: 90 });
        await expect(tdb.pool.query(`DELETE FROM "${schema}".triage`)).rejects.toThrow(/permission denied/);
        await expect(tdb.pool.query(`INSERT INTO "${schema}".projects (key, name, main_branch) VALUES ('x', 'x', 'main')`)).rejects.toThrow(/permission denied/);
        await expect(tdb.pool.query(`SELECT count(*) FROM "${schema}".scan_requests`)).rejects.toThrow(/permission denied/);
      } finally {
        await closeDb(tdb);
      }
      // CI reads triage: the triaged finding leaves the scan and the gate.
      const triaged = await runScan({ rootDir: repo, format: "json", requireHistory: true, failOnNew: true, env: ciEnv });
      expect(triaged.stderr).toEqual([]);
      expect(JSON.parse(triaged.output).stats.triaged).toBe(1);
      expect(triaged.exitCode).toBe(0);

      const ci = new pg.Client({ connectionString: asRole(roles.ci) });
      await ci.connect();
      try {
        await expect(ci.query(`INSERT INTO "${schema}".triage (project_key, fingerprint, rule_id, state, status, reason, severity, decided_by, source)
          VALUES ('p', 'f', 'r', 'false_positive', 'active', 'a long enough reason', 'high', 'x', 'cli')`)).rejects.toThrow(/permission denied/);
        await expect(ci.query(`SELECT count(*) FROM "${schema}".scan_requests`)).rejects.toThrow(/permission denied/);
        await expect(ci.query(`DELETE FROM "${schema}".scans`)).rejects.toThrow(/permission denied/);
        await expect(ci.query(`UPDATE "${schema}".scans SET branch = 'x'`)).rejects.toThrow(/permission denied/);
      } finally {
        await ci.end();
      }

      // Submitter: queue and list, nothing else.
      const cfg = mkdtempSync(join(tmpdir(), "scanx-roles-cfg-"));
      writeFileSync(join(cfg, "scanx.yaml"), `history:\n  schema: ${schema}\nqueue:\n  allowedRepos: ['https://github.com/acme/*']\n`);
      const subEnv = { SCANX_DB_URL: asRole(roles.submit) };
      expect((await runQueue("submit", { rootDir: cfg, format: "console", repoUrl: "https://github.com/acme/app" }, subEnv)).exitCode).toBe(0);
      expect((await runQueue("list", { rootDir: cfg, format: "json" }, subEnv)).exitCode).toBe(0);
      const sub = new pg.Client({ connectionString: asRole(roles.submit) });
      await sub.connect();
      try {
        await expect(sub.query(`SELECT count(*) FROM "${schema}".scans`)).rejects.toThrow(/permission denied/);
        await expect(sub.query(`UPDATE "${schema}".scan_requests SET status = 'done'`)).rejects.toThrow(/permission denied/);
      } finally {
        await sub.end();
      }

      // Worker: claims and completes.
      const wdb = openDb({ connection: { connectionString: asRole(roles.worker) }, schema, connectTimeoutMs: 5000 });
      try {
        expect((await wdb.pool.query(`SELECT count(*)::int AS n FROM "${schema}".triage`)).rows[0].n).toBe(2);
        expect(await claimDigestPeriod(wdb, "2026-09-28T07:00:00.000Z", "w")).toBe(true);
        const c = await claimNext(wdb, "w");
        expect(c).not.toBeNull();
        expect(await completeRequest(wdb, c!.id, c!.claimToken!, { status: "done", exitCode: 0 })).toBe(true);
      } finally {
        await closeDb(wdb);
      }
    } finally {
      await owner.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await closeDb(owner);
      for (const r of Object.values(roles)) {
        await admin.query(`DROP OWNED BY ${r}`).catch(() => {});
        await admin.query(`DROP ROLE IF EXISTS ${r}`).catch(() => {});
      }
      await admin.end();
    }
  });
});
