import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "@scanx-sec/core";
import { ScaAnalyzer } from "@scanx-sec/sca";

const OSV = fileURLToPath(new URL("./fixtures/osv", import.meta.url));
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { lodash: "^4" } }, "node_modules/lodash": { version: "4.17.20" } } }, null, 2);

function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "scanx-sca-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}
async function run(root: string, files: string[], dbPath: string) {
  const config = loadConfig(root);
  config.sca = { ...config.sca, dbPath };
  const warnings: string[] = [];
  const findings = await new ScaAnalyzer().run({ rootDir: root, files }, { config, warn: (m) => warnings.push(m), reportSkip: () => {} });
  return { findings, warnings };
}

describe("ScaAnalyzer (Plan 11 Task 2)", () => {
  it("reports an affected dependency at its lockfile line; test-directory lockfiles are fixtures", async () => {
    const root = repo({ "package-lock.json": LOCK, "test/fixtures/package-lock.json": LOCK, "src/a.ts": "x" });
    const { findings } = await run(root, ["package-lock.json", "test/fixtures/package-lock.json", "src/a.ts"], OSV);
    expect(findings.map((f) => [f.ruleId, f.file, f.startLine])).toEqual([["sca.npm", "package-lock.json", 9]]);
  });
  it("go.sum is read only where no go.mod pins the versions", async () => {
    const root = repo({
      "go.mod": "module m\n\nrequire github.com/a/b v1.0.0\n",
      "go.sum": "github.com/a/b v1.0.0 h1:x=\ngithub.com/a/b v0.9.0 h1:y=\n",
    });
    // v0.9.0 (go.sum only) is affected; v1.0.0 (go.mod, the selected version) is not.
    const { findings } = await run(root, ["go.mod", "go.sum"], OSV);
    expect(findings).toEqual([]);
    const sumOnly = repo({ "go.sum": "github.com/a/b v0.9.0 h1:y=\n" });
    expect((await run(sumOnly, ["go.sum"], OSV)).findings.map((f) => f.ruleId)).toEqual(["sca.go"]);
  });
  it("a .csproj is read only where no packages.lock.json resolves the versions (Plan 12)", async () => {
    const csproj = [
      "<Project>",
      "  <ItemGroup>",
      '    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />',
      "  </ItemGroup>",
      "</Project>",
      "",
    ].join("\n");
    const alone = repo({ "src/App/App.csproj": csproj });
    expect((await run(alone, ["src/App/App.csproj"], OSV)).findings.map((f) => [f.ruleId, f.file, f.startLine])).toEqual([["sca.nuget", "src/App/App.csproj", 3]]);
    const lock = JSON.stringify({ version: 1, dependencies: { "net8.0": { "Newtonsoft.Json": { type: "Direct", requested: "[12.0.1, )", resolved: "13.0.1" } } } }, null, 2);
    const locked = repo({ "src/App/App.csproj": csproj, "src/App/packages.lock.json": lock });
    expect((await run(locked, ["src/App/App.csproj", "src/App/packages.lock.json"], OSV)).findings).toEqual([]);
  });
  it("no advisory database: the run fails naming `scanx sca update` (the orchestrator marks sca degraded)", async () => {
    const root = repo({ "package-lock.json": LOCK });
    await expect(run(root, ["package-lock.json"], join(root, "no-db-here"))).rejects.toThrow(/scanx sca update/);
  });
  it("a repo without lockfiles does nothing and warns nothing", async () => {
    const root = repo({ "src/a.ts": "x" });
    expect(await run(root, ["src/a.ts"], join(root, "no-db-here"))).toEqual({ findings: [], warnings: [] });
  });
});

describe("sca config (Plan 11 Task 2)", () => {
  it("defaults: disabled, a home-directory cache, the OSV bucket", () => {
    const cfg = loadConfig(repo({}));
    expect(cfg.sca.enabled).toBe(false);
    expect(cfg.sca.dbPath).toBe("~/.cache/scanx/osv");
    expect(cfg.sca.feedUrl).toBe("https://osv-vulnerabilities.storage.googleapis.com");
  });
  it("validates the keys", () => {
    for (const bad of ["sca:\n  enabled: yes-please\n", "sca:\n  dbPath: 3\n", "sca:\n  feedUrl: ftp://x\n"]) {
      expect(() => loadConfig(repo({ "scanx.yaml": bad })), bad).toThrow(/sca\./);
    }
    expect(loadConfig(repo({ "scanx.yaml": "sca:\n  enabled: true\n  dbPath: /tmp/osv\n" })).sca).toMatchObject({ enabled: true, dbPath: "/tmp/osv" });
  });
});
