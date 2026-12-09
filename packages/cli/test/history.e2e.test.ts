import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { runScan, type ScanOptions } from "@scanx-sec/cli";

/**
 * End-to-end scan history: real PostgreSQL via SCANX_TEST_DB_URL (typed in the
 * shell, never saved), a throwaway schema per test. Skipped without it.
 */
const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

const KEY_A = 'const k = "AKIAQWERTYUIOPASDFGH";\n';
const KEY_B = 'const j = "AKIAZXCVBNMLKJHGFDSA";\n';

const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });

/** A git repo on `main` with one secret; findings are low severity so the fail-on gate stays green (exit 0). */
function repo(schema: string): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-hist-e2e-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "a.ts"), KEY_A);
  writeFileSync(join(root, "scanx.yaml"), [
    "analyzers: [secrets]",
    "failOn: high",
    "rules:",
    "  secrets-aws-access-key: { severity: low }",
    "history:",
    `  schema: ${schema}`,
    "  connectTimeoutMs: 3000",
  ].join("\n"));
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.name", "Ada Committer");
  git(root, "config", "user.email", "ada@example.test");
  git(root, "config", "commit.gpgsign", "false");
  git(root, "add", ".");
  git(root, "commit", "-q", "-m", "init");
  return root;
}

const schemaName = () => `scanx_e2e_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;

async function withPg<T>(fn: (c: pg.Client) => Promise<T>): Promise<T> {
  const c = new pg.Client({ connectionString: TEST_DB_URL });
  await c.connect();
  try { return await fn(c); } finally { await c.end(); }
}
const count = (schema: string, table: string) =>
  withPg(async (c) => Number((await c.query(`SELECT count(*)::int AS n FROM "${schema}".${table}`)).rows[0].n));
const dropSchema = (schema: string) => withPg((c) => c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`));

const scan = (root: string, extra: Partial<ScanOptions> = {}, env: Record<string, string | undefined> = { SCANX_DB_URL: TEST_DB_URL }) =>
  runScan({ rootDir: root, format: "json", env, ...extra });

describeDb("scan history e2e", { timeout: 60000 }, () => {
  it("records a scan when configured and leaves output and exit code unchanged", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema);
      const off = await scan(root, {}, { SCANX_HISTORY: "off" });
      const on = await scan(root);
      expect(on.exitCode).toBe(off.exitCode);
      expect(JSON.parse(on.output).findings).toEqual(JSON.parse(off.output).findings);
      expect(on.stderr).toEqual([]);
      expect(await count(schema, "scans")).toBe(1);
      const row = await withPg(async (c) => (await c.query(`SELECT branch, committer_email FROM "${schema}".scans`)).rows[0]);
      expect(row).toEqual({ branch: "main", committer_email: "ada@example.test" });
    } finally {
      await dropSchema(schema);
    }
  });

  it("--no-record records nothing", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema);
      await scan(root, { record: false });
      await expect(count(schema, "scans")).rejects.toThrow(); // schema never created
    } finally {
      await dropSchema(schema);
    }
  });

  it("--fail-on-new fails on a finding absent from the latest main scan and lists it", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema);
      expect((await scan(root)).exitCode).toBe(0);
      git(root, "checkout", "-q", "-b", "feat");
      writeFileSync(join(root, "src", "b.ts"), KEY_B);
      const gated = await scan(root, { failOnNew: true });
      expect(gated.exitCode).toBe(1);
      const out = JSON.parse(gated.output);
      expect(out.newSinceMain).toHaveLength(1);
      const newFinding = out.findings.find((f: { file: string }) => f.file === "src/b.ts");
      expect(out.newSinceMain).toEqual([newFinding.fingerprint]);
      expect(await count(schema, "scans")).toBe(2);
    } finally {
      await dropSchema(schema);
    }
  });

  it("--fail-on-new ignores findings of an analyzer the main-branch scan did not run", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema);
      writeFileSync(join(root, "src", "c.ts"), "function run(input: string) {\n  eval(input);\n}\n");
      git(root, "add", "."); git(root, "commit", "-q", "-m", "eval");
      expect((await scan(root)).exitCode).toBe(0); // main: secrets only (scanx.yaml)
      git(root, "checkout", "-q", "-b", "feat");
      const gated = await scan(root, { failOnNew: true, analyzers: ["secrets", "sast"] });
      const out = JSON.parse(gated.output);
      expect(out.findings.some((f: { analyzer: string }) => f.analyzer === "sast")).toBe(true);
      expect(out.newSinceMain).toEqual([]);
    } finally {
      await dropSchema(schema);
    }
  });

  it("--fail-on-new passes with a warning when no main-branch scan exists", async () => {
    const schema = schemaName();
    try {
      const root = repo(schema);
      git(root, "checkout", "-q", "-b", "feat");
      const r = await scan(root, { failOnNew: true });
      expect(r.exitCode).toBe(0);
      expect(r.stderr.join("\n")).toMatch(/no recorded main scan/);
    } finally {
      await dropSchema(schema);
    }
  });

  it("an unreachable explicit database is a masked warning; --require-history makes it exit 2", async () => {
    const root = repo(schemaName());
    const env = { SCANX_DB_URL: "postgres://postgres:s3cr3t-pw@127.0.0.1:1/x" };
    const base = await scan(root, {}, { SCANX_HISTORY: "off" });
    const r = await scan(root, {}, env);
    expect(r.exitCode).toBe(base.exitCode);
    expect(r.output).toBe(base.output.replace(/"durationMs": \d+/, r.output.match(/"durationMs": \d+/)![0]));
    expect(r.stderr).toHaveLength(1);
    expect(r.stderr[0]).toMatch(/^scan history: .*\*\*\*/);
    expect(r.stderr.join("") + r.output).not.toContain("s3cr3t-pw");
    expect((await scan(root, { requireHistory: true }, env)).exitCode).toBe(2);
  });

  it("an unreachable default connection is one short note, not a warning", async () => {
    const root = repo(schemaName());
    writeFileSync(join(root, "scanx.yaml"), "analyzers: [secrets]\nhistory:\n  host: 127.0.0.1\n  port: 1\n  connectTimeoutMs: 500\n");
    const r = await scan(root, {}, {});
    expect(r.stderr).toEqual(["scan history: not recorded (no database at 127.0.0.1:1/postgres)"]);
  });
});
