import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { loadConfig, loadCentralConfig, loadConfigFile, defaultConfigYaml, DEFAULT_EXCLUDES } from "@scanx-sec/core";

const dir = (yaml?: string) => {
  const d = mkdtempSync(join(tmpdir(), "scanx-cfg-"));
  if (yaml !== undefined) writeFileSync(join(d, "scanx.yaml"), yaml);
  return d;
};

describe("email mode, digest schedule and triage config", () => {
  it("defaults: email.mode new-only, weekly digest on monday 07 UTC, triage 90 days", () => {
    const c = loadConfig(dir());
    expect(c.email).toMatchObject({ mode: "new-only", digest: "weekly", digestDay: "mon", digestHourUtc: 7, digestCatchUpHours: 24 });
    expect(c.triage).toEqual({ maxAcceptDays: 90 });
  });

  it("reads every new key", () => {
    const c = loadConfig(dir("email:\n  mode: always\n  digest: 'off'\n  digestDay: fri\n  digestHourUtc: 0\ntriage:\n  maxAcceptDays: 30\n"));
    expect(c.email).toMatchObject({ mode: "always", digest: "off", digestDay: "fri", digestHourUtc: 0 });
    expect(c.triage).toEqual({ maxAcceptDays: 30 });
  });

  it("YAML's unquoted off (a boolean false) still turns the digest off", () => {
    expect(loadConfig(dir("email:\n  digest: off\n")).email.digest).toBe("off");
  });

  it.each([
    ["email:\n  mode: sometimes\n", /email\.mode/],
    ["email:\n  digest: daily\n", /email\.digest/],
    ["email:\n  digestDay: monday\n", /email\.digestDay/],
    ["email:\n  digestHourUtc: 24\n", /email\.digestHourUtc/],
    ["email:\n  digestHourUtc: 1.5\n", /email\.digestHourUtc/],
    ["email:\n  digestCatchUpHours: 169\n", /email\.digestCatchUpHours/],
    ["email:\n  digestCatchUpHours: -1\n", /email\.digestCatchUpHours/],
    ["triage:\n  maxAcceptDays: 0\n", /triage\.maxAcceptDays/],
    ["triage:\n  maxAcceptDays: ten\n", /triage\.maxAcceptDays/],
  ])("rejects %j", (yaml, re) => {
    expect(() => loadConfig(dir(yaml))).toThrow(re);
  });

  it("defaultConfigYaml documents the new keys and still loads", () => {
    const y = defaultConfigYaml();
    for (const k of ["mode: new-only", "digest: weekly", "digestDay: mon", "digestHourUtc: 7", "maxAcceptDays: 90"]) expect(y).toContain(k);
    const d = dir(y);
    expect(() => loadConfig(d)).not.toThrow();
    // Uncommented, the documented values are valid and equal the defaults.
    const uncommented = y.split("\n").filter((l) => /^#\s{3}(mode|digest|digestDay|digestHourUtc|maxAcceptDays):/.test(l))
      .map((l) => l.replace(/^#\s{3}/, "").replace(/\s+#.*$/, ""));
    expect(uncommented).toHaveLength(5);
    const parsed = parse(uncommented.join("\n")) as Record<string, unknown>;
    expect(parsed).toMatchObject({ mode: "new-only", digest: "weekly", digestDay: "mon", digestHourUtc: 7, maxAcceptDays: 90 });
  });
});

describe("loadCentralConfig", () => {
  const central = (yaml: string) => {
    const d = mkdtempSync(join(tmpdir(), "scanx-central-"));
    const f = join(d, "central.yaml");
    writeFileSync(f, yaml);
    return f;
  };

  it("the central file is the config; the repo contributes only exclude, and the other keys are listed", () => {
    const f = central("failOn: critical\nexclude: ['gen/**']\n");
    const repo = dir("failOn: low\nrules:\n  x: { enabled: false }\nexclude: ['legacy/**']\n");
    const r = loadCentralConfig(f, repo);
    expect(r.config.failOn).toBe("critical");
    expect(r.config.rules).toEqual({});
    expect(r.config.exclude).toEqual([...DEFAULT_EXCLUDES, "gen/**", "legacy/**"]);
    expect(r.repoExcludes).toEqual(["legacy/**"]);
    expect(r.ignoredKeys).toEqual(["failOn", "rules"]);
  });

  it("invalid ignored keys do not fail (failOn: bogus in the repo file)", () => {
    const r = loadCentralConfig(central("failOn: high\n"), dir("failOn: bogus\nhistory:\n  port: nope\n"));
    expect(r.config.failOn).toBe("high");
    expect(r.ignoredKeys).toEqual(["failOn", "history"]);
  });

  it("a repo exclude already in the central list is not reported as repo-added", () => {
    const r = loadCentralConfig(central("exclude: ['gen/**']\n"), dir("exclude: ['gen/**', 'old/**']\n"));
    expect(r.repoExcludes).toEqual(["old/**"]);
    expect(r.config.exclude.filter((e) => e === "gen/**")).toHaveLength(1);
  });

  it("no repo scanx.yaml: nothing added, nothing ignored", () => {
    const r = loadCentralConfig(central("failOn: medium\n"), dir());
    expect(r).toMatchObject({ repoExcludes: [], ignoredKeys: [] });
    expect(r.config.failOn).toBe("medium");
  });

  it("an empty repo scanx.yaml is fine", () => {
    expect(loadCentralConfig(central("failOn: medium\n"), dir("")).ignoredKeys).toEqual([]);
  });

  it("a missing central file is an error naming the path", () => {
    const missing = join(tmpdir(), "does-not-exist-scanx", "central.yaml");
    expect(() => loadCentralConfig(missing, dir())).toThrow(missing);
    expect(() => loadConfigFile(missing)).toThrow(missing);
  });

  it("an invalid central file is an error", () => {
    expect(() => loadCentralConfig(central("failOn: bogus\n"), dir())).toThrow(/failOn/);
  });

  it("a malformed repo exclude (not a list of strings) is an error naming the repo file", () => {
    const repo = dir("exclude: legacy/**\n");
    expect(() => loadCentralConfig(central("failOn: high\n"), repo)).toThrow(join(repo, "scanx.yaml"));
  });
});
