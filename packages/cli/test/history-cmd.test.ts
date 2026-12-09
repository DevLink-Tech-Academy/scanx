import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { runScan } from "@scanx-sec/cli";
import { runHistory } from "../src/commands/history.js";

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });

function repo(schema: string): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-hist-cmd-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
  writeFileSync(join(root, "scanx.yaml"), `analyzers: [secrets]\nhistory:\n  schema: ${schema}\n  project: acme/app\n`);
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.name", "Ada Committer");
  git(root, "config", "user.email", "ada@example.test");
  git(root, "config", "commit.gpgsign", "false");
  git(root, "add", ".");
  git(root, "commit", "-q", "-m", "init");
  return root;
}

const dropSchema = async (schema: string) => {
  const c = new pg.Client({ connectionString: TEST_DB_URL });
  await c.connect();
  try { await c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await c.end(); }
};

describeDb("scanx history commands", { timeout: 60000 }, () => {
  it("list, show, diff, trend, issues, export and migrate over recorded scans", async () => {
    const schema = `scanx_cmd_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const env = { SCANX_DB_URL: TEST_DB_URL };
    try {
      const root = repo(schema);
      await runScan({ rootDir: root, format: "json", env });
      writeFileSync(join(root, "src", "b.ts"), 'const j = "AKIAZXCVBNMLKJHGFDSA";\n');
      await runScan({ rootDir: root, format: "json", env });
      writeFileSync(join(root, "src", "a.ts"), "const k = process.env.KEY;\n");
      const third = await runScan({ rootDir: root, format: "json", env });

      const h = (cmd: Parameters<typeof runHistory>[0], args: Partial<Parameters<typeof runHistory>[1]> = {}) =>
        runHistory(cmd, { rootDir: root, format: "json", ...args }, env);

      const list = await h("list");
      expect(list.exitCode).toBe(0);
      const rows = JSON.parse(list.output);
      expect(rows).toHaveLength(3);
      expect(rows[0]).toMatchObject({ branch: "main", committerEmail: "ada@example.test", newCount: 0, fixedCount: 1 });
      expect(rows[1]).toMatchObject({ newCount: 1, fixedCount: 0 });

      const exported = await h("export", { ref: "latest" });
      expect(exported.output).toBe(third.output);
      const sarif = await h("export", { ref: "latest", format: "sarif" });
      expect(JSON.parse(sarif.output).version).toBe("2.1.0");

      const diff = JSON.parse((await h("diff", { ref: "latest" })).output);
      expect(diff.newFindings).toHaveLength(0);
      expect(diff.fixedFindings.map((f: { file: string }) => f.file)).toEqual(["src/a.ts"]);

      const trend = JSON.parse((await h("trend", { by: "rule" })).output);
      expect(trend.map((t: { buckets: Record<string, number> }) => t.buckets["secrets-aws-access-key"])).toEqual([1, 2, 1]);

      const fixed = JSON.parse((await h("issues", { state: "fixed" })).output);
      expect(fixed).toHaveLength(1);

      const show = await h("show", { ref: "latest", format: "console" });
      expect(show.output).toMatch(/scan #\d+ .*main/);
      expect(show.output).toMatch(/src\/b\.ts/);

      const consoleList = await h("list", { format: "console" });
      expect(consoleList.output).toMatch(/ada@example\.test/);

      // A long branch name is cut and never runs into the next column.
      git(root, "checkout", "-q", "-b", "feature/a-very-long-branch-name");
      await runScan({ rootDir: root, format: "json", env });
      const longList = (await h("list", { format: "console", branch: "feature/a-very-long-branch-name" })).output;
      expect(longList.split("\n")[1]).toMatch(/feature\/a-very… [0-9a-f]{8} /);

      expect((await h("migrate", { format: "console" })).output).toMatch(/schema at v4/);

      const unknown = await h("show", { ref: "999999" });
      expect(unknown.exitCode).toBe(1);
      expect(unknown.output).toMatch(/no scan '999999' for project acme\/app/);
    } finally {
      await dropSchema(schema);
    }
  });
});

describeDb("scanx history export --format sarif", { timeout: 60000 }, () => {
  it("names the scanx version the scan was recorded with, not the running one", async () => {
    const schema = `scanx_cmd_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const env = { SCANX_DB_URL: TEST_DB_URL };
    try {
      const root = repo(schema);
      await runScan({ rootDir: root, format: "json", env });
      const c = new pg.Client({ connectionString: TEST_DB_URL });
      await c.connect();
      try { await c.query(`UPDATE "${schema}".scans SET scanx_version = '0.0.1-recorded'`); } finally { await c.end(); }
      const sarif = await runHistory("export", { rootDir: root, format: "sarif", ref: "latest" }, env);
      expect(JSON.parse(sarif.output).runs[0].tool.driver.version).toBe("0.0.1-recorded");
    } finally {
      await dropSchema(schema);
    }
  });
});

describeDb("scanx history read commands on an empty database", () => {
  it("do not create the schema, and say there is no history yet", async () => {
    const schema = `scanx_cmd_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const root = mkdtempSync(join(tmpdir(), "scanx-hist-empty-"));
    writeFileSync(join(root, "scanx.yaml"), `history:\n  schema: ${schema}\n`);
    try {
      const r = await runHistory("list", { rootDir: root, format: "console" }, { SCANX_DB_URL: TEST_DB_URL });
      expect(r.exitCode).toBe(1);
      expect(r.output).toMatch(/no scan history .* yet/);
      const c = new pg.Client({ connectionString: TEST_DB_URL });
      await c.connect();
      try {
        expect((await c.query("SELECT count(*)::int AS n FROM pg_namespace WHERE nspname = $1", [schema])).rows[0].n).toBe(0);
      } finally { await c.end(); }
    } finally {
      await dropSchema(schema);
    }
  });
});

describe("scanx history count options", () => {
  it("--limit / --last must be positive integers (usage error, never reaching SQL)", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-hist-usage-"));
    // An unreachable database: a bad value must be rejected before connecting.
    const env = { SCANX_DB_URL: "postgres://u:p@127.0.0.1:1/x" };
    for (const bad of [Number.NaN, 0, -3, 1.5, Number.POSITIVE_INFINITY]) {
      expect(await runHistory("list", { rootDir: root, format: "console", limit: bad }, env))
        .toEqual({ exitCode: 1, output: "scanx history: --limit must be a positive integer" });
      expect(await runHistory("trend", { rootDir: root, format: "console", last: bad }, env))
        .toEqual({ exitCode: 1, output: "scanx history: --last must be a positive integer" });
    }
  });
});

describe("scanx history without a database", () => {
  it("disabled history exits 1 with a clear message", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-hist-off-"));
    const r = await runHistory("list", { rootDir: root, format: "console" }, { SCANX_HISTORY: "off" });
    expect(r.exitCode).toBe(1);
    expect(r.output).toMatch(/scan history is off/);
  });
  it("an unreachable database exits 1 naming SCANX_DB_URL / PGUSER / PGPASSWORD, password masked", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-hist-down-"));
    writeFileSync(join(root, "scanx.yaml"), "history:\n  connectTimeoutMs: 500\n");
    const r = await runHistory("list", { rootDir: root, format: "console" }, { SCANX_DB_URL: "postgres://u:hunter2@127.0.0.1:1/x" });
    expect(r.exitCode).toBe(1);
    expect(r.output).toMatch(/cannot reach postgres:\/\/u:\*\*\*@127\.0\.0\.1:1\/x/);
    expect(r.output).toMatch(/SCANX_DB_URL/);
    expect(r.output).not.toContain("hunter2");
  });
});
