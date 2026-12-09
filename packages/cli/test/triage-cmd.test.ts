import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { runScan } from "@scanx-sec/cli";
import { runTriage, type TriageArgs } from "../src/commands/triage.js";

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;
const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });

function repo(schema: string, severity: string): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-triage-cmd-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
  writeFileSync(join(root, "scanx.yaml"), ["analyzers: [secrets]", "rules:", `  secrets-aws-access-key: { severity: ${severity} }`,
    "history:", `  schema: ${schema}`, "  project: acme/app", "triage:", "  maxAcceptDays: 30"].join("\n"));
  git(root, "init", "-q", "-b", "main");
  git(root, "-c", "user.name=Ada", "-c", "user.email=ada@example.test", "-c", "commit.gpgsign=false", "add", ".");
  git(root, "-c", "user.name=Ada", "-c", "user.email=ada@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init");
  return root;
}

async function setup(severity = "high"): Promise<{ root: string; fp: string; schema: string; env: Record<string, string | undefined> }> {
  const schema = `scanx_tcmd_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
  const env = { SCANX_DB_URL: TEST_DB_URL };
  const root = repo(schema, severity);
  const r = await runScan({ rootDir: root, format: "json", env });
  return { root, schema, env, fp: JSON.parse(r.output).findings[0].fingerprint as string };
}
async function dropSchema(schema: string): Promise<void> {
  const c = new pg.Client({ connectionString: TEST_DB_URL });
  await c.connect();
  try { await c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await c.end(); }
}
const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);

describeDb("scanx triage", { timeout: 120000 }, () => {
  it("set false-positive → active; list shows it (console and json); the next scan honours it", async () => {
    const s = await setup();
    try {
      const t = (cmd: Parameters<typeof runTriage>[0], a: Partial<TriageArgs>) => runTriage(cmd, { rootDir: s.root, format: "console", ...a }, s.env);
      const set = await t("set", { fingerprint: s.fp, state: "false-positive", reason: "test fixture key, not real", by: "ada@example.test" });
      expect(set.exitCode).toBe(0);
      expect(set.output).toMatch(/^scanx triage: decision #\d+ false_positive .* active$/);
      const list = await t("list", {});
      expect(list.output.split("\n")[0]).toMatch(/^#ID\s+STATUS\s+STATE/);
      expect(list.output).toContain("false_positive");
      const json = JSON.parse((await t("list", { format: "json" })).output);
      expect(json).toHaveLength(1);
      expect(json[0]).toMatchObject({ projectKey: "acme/app", fingerprint: s.fp, status: "active", source: "cli", ruleId: "secrets-aws-access-key" });
      const scan = await runScan({ rootDir: s.root, format: "json", env: s.env });
      expect(JSON.parse(scan.output).stats.triaged).toBe(1);
    } finally {
      await dropSchema(s.schema);
    }
  });

  it("accepted-risk needs --expires within triage.maxAcceptDays", async () => {
    const s = await setup();
    try {
      const base = { rootDir: s.root, format: "console" as const, fingerprint: s.fp, state: "accepted-risk" as const, reason: "compensating WAF rule in place", by: "ada" };
      expect((await runTriage("set", base, s.env)).exitCode).toBe(1);
      const far = await runTriage("set", { ...base, expires: inDays(45) }, s.env);
      expect(far.exitCode).toBe(1);
      expect(far.output).toMatch(/30 days/);
      expect((await runTriage("set", { ...base, expires: "not-a-date" }, s.env)).exitCode).toBe(1);
      expect((await runTriage("set", { ...base, expires: inDays(20) }, s.env)).exitCode).toBe(0);
    } finally {
      await dropSchema(s.schema);
    }
  });

  it("critical: pending until a different person approves; revoke keeps the row", async () => {
    const s = await setup("critical");
    try {
      const a = { rootDir: s.root, format: "console" as const };
      const set = await runTriage("set", { ...a, fingerprint: s.fp, state: "false-positive", reason: "test fixture key, not real", by: "Ada" }, s.env);
      expect(set.exitCode).toBe(0);
      expect(set.output).toMatch(/pending_approval/);
      const id = Number(/#(\d+)/.exec(set.output)![1]);
      const same = await runTriage("approve", { ...a, id, by: " ada " }, s.env);
      expect(same.exitCode).toBe(1);
      expect(same.output).toMatch(/different person/);
      const ok = await runTriage("approve", { ...a, id, by: "bob" }, s.env);
      expect(ok.exitCode).toBe(0);
      expect(ok.output).toMatch(/approved by bob/);
      const rv = await runTriage("revoke", { ...a, id, by: "bob", reason: "key turned out to be live" }, s.env);
      expect(rv.exitCode).toBe(0);
      const listed = JSON.parse((await runTriage("list", { ...a, format: "json", status: "revoked" }, s.env)).output);
      expect(listed.map((x: { id: number }) => x.id)).toEqual([id]);
    } finally {
      await dropSchema(s.schema);
    }
  });

  it("usage errors exit 1: unknown fingerprint, missing --by / --reason / id, bad --state / --status", async () => {
    const s = await setup();
    try {
      const a = { rootDir: s.root, format: "console" as const };
      expect((await runTriage("set", { ...a, fingerprint: "nope", state: "false-positive", reason: "test fixture key, not real", by: "ada" }, s.env)).output)
        .toMatch(/nope.*not found/);
      expect((await runTriage("set", { ...a, fingerprint: s.fp, state: "false-positive", reason: "test fixture key, not real" }, s.env)).exitCode).toBe(1);
      expect((await runTriage("set", { ...a, fingerprint: s.fp, state: "maybe" as never, reason: "test fixture key, not real", by: "a" }, s.env)).exitCode).toBe(1);
      expect((await runTriage("approve", { ...a, by: "bob" }, s.env)).exitCode).toBe(1);
      expect((await runTriage("revoke", { ...a, id: 1, by: "bob" }, s.env)).exitCode).toBe(1);
      expect((await runTriage("list", { ...a, status: "gone" }, s.env)).exitCode).toBe(1);
    } finally {
      await dropSchema(s.schema);
    }
  });
});
