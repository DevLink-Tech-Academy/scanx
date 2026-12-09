import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { closeDb, loadReport, MIGRATIONS, openDb, setTriage, type Db, type NewTriage } from "@scanx-sec/history";
import { runScan, type ScanOptions } from "@scanx-sec/cli";

/** `scanx scan` honouring triage decisions: real PostgreSQL via SCANX_TEST_DB_URL, a throwaway schema per test. */
const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

const KEY_A = 'const k = "AKIAQWERTYUIOPASDFGH";\n';
const KEY_B = 'const j = "AKIAZXCVBNMLKJHGFDSA";\n';
const KEY_C = 'const m = "AKIAPOIUYTREWQLKJHGF";\n';

const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });
const schemaName = () => `scanx_tri_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;

function repo(schema: string, severity = "high"): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-triage-e2e-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "a.ts"), KEY_A);
  writeFileSync(join(root, "src", "b.ts"), KEY_B);
  writeFileSync(join(root, "scanx.yaml"), [
    "analyzers: [secrets]", "failOn: high", "rules:", `  secrets-aws-access-key: { severity: ${severity} }`,
    "history:", `  schema: ${schema}`, "  connectTimeoutMs: 3000",
  ].join("\n"));
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.name", "Ada Committer");
  git(root, "config", "user.email", "ada@example.test");
  git(root, "config", "commit.gpgsign", "false");
  git(root, "add", ".");
  git(root, "commit", "-q", "-m", "init");
  return root;
}

const env = () => ({ SCANX_DB_URL: TEST_DB_URL });
const scan = (root: string, extra: Partial<ScanOptions> = {}) => runScan({ rootDir: root, format: "json", env: env(), ...extra });
const fps = (output: string) => (JSON.parse(output).findings as { file: string; fingerprint: string }[]);
const fpOf = (output: string, file: string) => fps(output).find((f) => f.file.endsWith(file))!.fingerprint;

async function withSchema(fn: (schema: string, db: Db) => Promise<void>): Promise<void> {
  const schema = schemaName();
  const db = openDb({ connection: { connectionString: TEST_DB_URL! }, schema, connectTimeoutMs: 5000 });
  try {
    await fn(schema, db);
  } finally {
    await db.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
    await closeDb(db);
  }
}
const projectKey = async (db: Db) => String((await db.pool.query(`SELECT key FROM ${db.schema}.projects`)).rows[0].key);
const decide = (db: Db, t: Partial<NewTriage> & { projectKey: string; fingerprint: string }) => setTriage(db, {
  ruleId: "secrets-aws-access-key", state: "false_positive", reason: "test fixture key, not a credential", severity: "high",
  decidedBy: "ada@example.test", source: "cli", ...t,
}, { maxAcceptDays: 90 });

describeDb("scan honours triage", { timeout: 120000 }, () => {
  it("removes actively triaged findings from findings, gate, JSON stats, console, PDF and the recorded scan", async () => withSchema(async (schema, db) => {
    const root = repo(schema);
    const first = await scan(root);
    expect(first.exitCode).toBe(1);
    expect(fps(first.output)).toHaveLength(2);
    expect(JSON.parse(first.output).stats.triaged).toBe(0);
    const key = await projectKey(db);

    await decide(db, { projectKey: key, fingerprint: fpOf(first.output, "a.ts") });
    const one = await scan(root);
    expect(one.stderr).toEqual([]);
    expect(fps(one.output).map((f) => f.file)).toEqual(["src/b.ts"]);
    expect(JSON.parse(one.output).stats.triaged).toBe(1);
    expect(JSON.parse(one.output).summary.triage).toEqual({ falsePositive: 1, acceptedRisk: 0 });
    expect(one.exitCode).toBe(1);

    await decide(db, {
      projectKey: key, fingerprint: fpOf(first.output, "b.ts"), state: "accepted_risk",
      expiresAt: new Date(Date.now() + 10 * 86_400_000),
    });
    const both = await scan(root);
    expect(both.exitCode).toBe(0);
    expect(fps(both.output)).toEqual([]);
    expect(JSON.parse(both.output).stats.triaged).toBe(2);
    expect((await loadReport(db, both.scanId!)).stats.triaged).toBe(2);
    expect((await loadReport(db, both.scanId!)).findings).toEqual([]);

    const text = await scan(root, { format: "console" });
    expect(text.output).toContain("Triaged: 2 (false positive 1, accepted risk 1)");
    const pdf = join(mkdtempSync(join(tmpdir(), "scanx-triage-pdf-")), "r.pdf");
    expect((await scan(root, { format: "pdf", output: pdf })).exitCode).toBe(0);
    expect(existsSync(pdf)).toBe(true);
  }));

  it("--fail-on-new ignores a triaged new finding", async () => withSchema(async (schema, db) => {
    const root = repo(schema);
    await scan(root, { failOn: "critical" });
    git(root, "checkout", "-q", "-b", "feature");
    writeFileSync(join(root, "src", "c.ts"), KEY_C);
    git(root, "add", ".");
    git(root, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "c");
    const before = await scan(root, { failOn: "critical", failOnNew: true });
    expect(before.exitCode).toBe(1);
    expect(JSON.parse(before.output).newSinceMain).toHaveLength(1);
    await decide(db, { projectKey: await projectKey(db), fingerprint: fpOf(before.output, "c.ts") });
    const after = await scan(root, { failOn: "critical", failOnNew: true });
    expect(after.exitCode).toBe(0);
    expect(JSON.parse(after.output).newSinceMain).toEqual([]);
  }));

  it("a pending (critical, unapproved) decision does not suppress", async () => withSchema(async (schema, db) => {
    const root = repo(schema, "critical");
    const first = await scan(root);
    const t = await decide(db, { projectKey: await projectKey(db), fingerprint: fpOf(first.output, "a.ts"), severity: "critical" });
    expect(t.status).toBe("pending_approval");
    const again = await scan(root);
    expect(fps(again.output)).toHaveLength(2);
    expect(JSON.parse(again.output).stats.triaged).toBe(0);
  }));

  it("a v3 database without the triage table: the scan runs as before, without a note, and upgrades it", async () => withSchema(async (schema, db) => {
    await db.pool.query(`CREATE SCHEMA ${db.schema}`);
    await db.pool.query(`CREATE TABLE ${db.schema}.schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
    for (const m of MIGRATIONS.filter((x) => x.version <= 3)) {
      await db.pool.query(m.sql(db.schema));
      await db.pool.query(`INSERT INTO ${db.schema}.schema_migrations (version) VALUES ($1)`, [m.version]);
    }
    const root = repo(schema);
    const r = await scan(root);
    expect(r.stderr).toEqual([]);
    expect(r.exitCode).toBe(1);
    expect(fps(r.output)).toHaveLength(2);
    expect(r.scanId).toBeGreaterThan(0);
  }));

  it("a triage table this role cannot read: one note, the scan is otherwise unchanged", async () => withSchema(async (schema, db) => {
    const root = repo(schema);
    await scan(root);
    const role = `scanx_tri_ro_${process.pid}_${Math.random().toString(36).slice(2, 6)}`;
    const admin = new pg.Client({ connectionString: TEST_DB_URL });
    await admin.connect();
    try {
      await admin.query(`CREATE ROLE ${role} NOLOGIN`);
      await admin.query(`GRANT USAGE ON SCHEMA "${schema}" TO ${role}`);
      await admin.query(`GRANT SELECT ON ALL TABLES IN SCHEMA "${schema}" TO ${role}`);
      await admin.query(`REVOKE SELECT ON "${schema}".triage FROM ${role}`);
      const url = `${TEST_DB_URL}${TEST_DB_URL!.includes("?") ? "&" : "?"}options=-c%20role%3D${role}`;
      const r = await runScan({ rootDir: root, format: "json", record: false, env: { SCANX_DB_URL: url } });
      expect(r.stderr.filter((l) => /triage not applied/.test(l))).toHaveLength(1);
      expect(r.stderr[0]).toMatch(/^scan history: triage not applied: .*permission denied/);
      expect(r.exitCode).toBe(1);
      expect(fps(r.output)).toHaveLength(2);
    } finally {
      await admin.query(`DROP OWNED BY ${role}`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS ${role}`).catch(() => {});
      await admin.end();
    }
  }));

  it("history off: no triage is applied and nothing is said about it", async () => {
    const root = repo(schemaName());
    const r = await runScan({ rootDir: root, format: "json", env: { SCANX_HISTORY: "off" } });
    expect(r.stderr).toEqual([]);
    expect(JSON.parse(r.output).stats.triaged).toBe(0);
  });
});
