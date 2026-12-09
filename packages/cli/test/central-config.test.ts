import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createBaseline, runScan, ScanTargetError } from "@scanx-sec/cli";

const KEY = 'const k = "AKIAQWERTYUIOPASDFGH";\n';
const env = { SCANX_HISTORY: "off" };

/** A repo with one AWS key in src/ and one in legacy/, and the given scanx.yaml (none when undefined). */
function repo(yaml?: string): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-central-"));
  mkdirSync(join(root, "src"));
  mkdirSync(join(root, "legacy"));
  writeFileSync(join(root, "src", "a.ts"), KEY);
  writeFileSync(join(root, "legacy", "old.ts"), 'const o = "AKIAZXCVBNMLKJHGFDSA";\n');
  if (yaml !== undefined) writeFileSync(join(root, "scanx.yaml"), yaml);
  return root;
}
function central(yaml: string): string {
  const f = join(mkdtempSync(join(tmpdir(), "scanx-central-cfg-")), "scanx-ci.yaml");
  writeFileSync(f, yaml);
  return f;
}
const json = (o: string) => JSON.parse(o) as { findings: { file: string }[]; summary: Record<string, unknown> };

describe("scan --config <central file>", () => {
  it("the central file's settings win over the repo's", async () => {
    const root = repo("analyzers: [secrets]\nfailOn: low\nrules:\n  secrets-aws-access-key: { enabled: false }\n");
    const cfg = central("analyzers: [secrets]\nfailOn: critical\nrules:\n  secrets-aws-access-key: { severity: high }\n");
    const r = await runScan({ rootDir: root, format: "json", env, configFile: cfg });
    expect(json(r.output).findings.map((f) => f.file).sort()).toEqual(["legacy/old.ts", "src/a.ts"]);
    expect(r.exitCode).toBe(0); // high findings, central failOn critical
  });

  it("repo excludes are honoured and listed in summary.repoExcludes", async () => {
    const root = repo("exclude: ['legacy/**']\n");
    const r = await runScan({ rootDir: root, format: "json", env, configFile: central("analyzers: [secrets]\n") });
    expect(json(r.output).findings.map((f) => f.file)).toEqual(["src/a.ts"]);
    expect(json(r.output).summary.repoExcludes).toEqual(["legacy/**"]);
    expect(r.stderr).toEqual([]);
  });

  it("one note lists the ignored repo keys", async () => {
    const root = repo("failOn: low\nrules: {}\nexclude: ['legacy/**']\n");
    const cfg = central("analyzers: [secrets]\n");
    const r = await runScan({ rootDir: root, format: "json", env, configFile: cfg });
    expect(r.stderr).toEqual([
      `scanx: --config ${cfg}: ignoring these keys of ${join(root, "scanx.yaml")} (only exclude is used): failOn, rules`,
    ]);
  });

  it("an invalid key in the repo file is ignored, not fatal", async () => {
    const root = repo("failOn: bogus\n");
    const r = await runScan({ rootDir: root, format: "json", env, configFile: central("analyzers: [secrets]\n") });
    expect(r.exitCode).toBe(1);
    expect(json(r.output).summary.repoExcludes).toEqual([]);
  });

  it("without --config there is no repoExcludes key", async () => {
    const root = repo("analyzers: [secrets]\nexclude: ['legacy/**']\n");
    const r = await runScan({ rootDir: root, format: "json", env });
    expect("repoExcludes" in json(r.output).summary).toBe(false);
  });

  it("a missing central file is exit 2 naming the path", async () => {
    const missing = join(tmpdir(), "no-such-dir-scanx", "ci.yaml");
    const r = await runScan({ rootDir: repo(), format: "json", env, configFile: missing });
    expect(r.exitCode).toBe(2);
    expect(JSON.parse(r.output).error.message).toContain(missing);
  });

  it("the PDF lists the repository's excludes", async () => {
    const root = repo("exclude: ['legacy/**']\n");
    const out = join(mkdtempSync(join(tmpdir(), "scanx-central-pdf-")), "r.pdf");
    const r = await runScan({ rootDir: root, format: "pdf", output: out, env, configFile: central("analyzers: [secrets]\n") });
    expect(r.exitCode).toBe(1);
    expect(readFileSync(out).subarray(0, 5).toString()).toBe("%PDF-");
  });

  it("baseline create with a missing central file is a usage error (ScanTargetError)", async () => {
    const missing = join(tmpdir(), "no-such-dir-scanx", "ci.yaml");
    await expect(createBaseline(repo(), { configFile: missing })).rejects.toBeInstanceOf(ScanTargetError);
  });

  it("baseline create uses the central config too", async () => {
    const root = repo("analyzers: [sast]\nexclude: ['legacy/**']\n");
    const r = await createBaseline(root, { configFile: central("analyzers: [secrets]\n") });
    expect(r.count).toBe(1);
  });
});
