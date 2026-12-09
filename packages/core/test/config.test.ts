import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { configNamesAnalyzers, defaultAnalyzers, loadConfig, defaultConfigYaml, DEFAULT_EXCLUDES, DEFAULT_HISTORY, DEFAULT_QUEUE, DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS, DEFAULT_SUMMARY_ROUNDS } from "@scanx-sec/core";

describe("configNamesAnalyzers / defaultAnalyzers", () => {
  const dir = (yaml?: string) => {
    const d = mkdtempSync(join(tmpdir(), "scanx-an-"));
    if (yaml !== undefined) writeFileSync(join(d, "scanx.yaml"), yaml);
    return d;
  };
  it("is true only when the scanx.yaml itself names analyzers", () => {
    expect(configNamesAnalyzers(dir())).toBe(false); // no file
    expect(configNamesAnalyzers(dir(""))).toBe(false);
    expect(configNamesAnalyzers(dir("sca:\n  enabled: true\n"))).toBe(false); // key absent
    expect(configNamesAnalyzers(dir("analyzers:\n"))).toBe(false); // null
    expect(configNamesAnalyzers(dir("analyzers: []\n"))).toBe(false); // empty list names nothing
    expect(configNamesAnalyzers(dir("# analyzers: [secrets, sast]\nfailOn: high\n"))).toBe(false); // commented out
    expect(configNamesAnalyzers(dir("analyzers: [secrets, sast]\n"))).toBe(true);
  });
  it("defaultAnalyzers adds sca when sca.enabled", () => {
    expect(defaultAnalyzers(loadConfig(dir()))).toEqual(["secrets", "sast"]);
    expect(defaultAnalyzers(loadConfig(dir("sca:\n  enabled: true\n")))).toEqual(["secrets", "sast", "sca"]);
    expect(defaultAnalyzers(loadConfig(dir("analyzers: [secrets, sca]\nsca:\n  enabled: true\n")))).toEqual(["secrets", "sca"]);
  });
});

describe("loadConfig", () => {
  it("returns defaults when scanx.yaml is absent", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    const cfg = loadConfig(dir);
    expect(cfg.failOn).toBe("high");
    expect(cfg.analyzers).toEqual(["secrets", "sast"]);
    expect(cfg.exclude).toEqual(DEFAULT_EXCLUDES);
    expect(cfg.rules).toEqual({});
  });
  it("merges scanx.yaml over defaults", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), [
      "failOn: medium",
      "analyzers: [secrets]",
      "exclude:",
      "  - 'legacy/**'",
      "rules:",
      "  secrets-jwt:",
      "    enabled: false",
      "  secrets-aws-access-key:",
      "    severity: high",
    ].join("\n"));
    const cfg = loadConfig(dir);
    expect(cfg.failOn).toBe("medium");
    expect(cfg.analyzers).toEqual(["secrets"]);
    expect(cfg.exclude).toContain("legacy/**");
    expect(cfg.exclude).toContain("**/node_modules/**"); // defaults kept
    expect(cfg.rules["secrets-jwt"].enabled).toBe(false);
    expect(cfg.rules["secrets-aws-access-key"].severity).toBe("high");
  });
  it("throws a readable error on an invalid failOn value", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), "failOn: HIGH\n");
    expect(() => loadConfig(dir)).toThrow(/scanx\.yaml/);
    expect(() => loadConfig(dir)).toThrow(/HIGH/);
    expect(() => loadConfig(dir)).toThrow(/lowercase/i);
  });
  it("returns fresh arrays on every call (no shared mutable defaults)", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    const a = loadConfig(dir);
    const b = loadConfig(dir);
    expect(a.analyzers).not.toBe(b.analyzers);
    expect(a.exclude).not.toBe(b.exclude);
    (a.analyzers as string[]).push("poison-analyzer");
    a.exclude.push("poison/**");
    const c = loadConfig(dir);
    expect(c.analyzers).not.toContain("poison-analyzer");
    expect(c.exclude).not.toContain("poison/**");
    expect(() => (DEFAULT_EXCLUDES as string[]).push("nope")).toThrow();
    // Generated sub-folders only: a source directory named target or obj is still scanned.
    expect(DEFAULT_EXCLUDES).toEqual(expect.arrayContaining(["**/target/classes/**", "**/.gradle/**", "**/__pycache__/**", "**/obj/Debug/**"]));
    expect(DEFAULT_EXCLUDES).not.toContain("**/target/**");
    expect(DEFAULT_EXCLUDES).not.toContain("**/obj/**");
  });
  it("returns fresh arrays when scanx.yaml is present too", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), "analyzers: [secrets]\n");
    const a = loadConfig(dir);
    const b = loadConfig(dir);
    expect(a.analyzers).not.toBe(b.analyzers);
    (a.analyzers as string[]).push("poison-analyzer");
    expect(loadConfig(dir).analyzers).toEqual(["secrets"]);
  });
  it("throws a readable error on malformed yaml", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), "failOn: [unclosed");
    expect(() => loadConfig(dir)).toThrow(/scanx\.yaml/);
  });
  it("default analyzers list matches what this build actually ships", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    const cfg = loadConfig(dir);
    expect(cfg.analyzers).toEqual(["secrets", "sast"]);
  });
  it("sast config block defaults and merges", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    expect(loadConfig(dir).sast).toEqual({
      linkBudgetMs: 30000, linkFanoutMax: 3, linkRawWidthMax: 12, skipTests: true,
      testDirs: ["test", "tests", "__tests__", "__mocks__", "spec", "testdata"],
      views: { modelSourceWhenUnlinked: true }, taintGuards: {}, summaryRounds: DEFAULT_SUMMARY_ROUNDS,
    });
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  linkBudgetMs: 5\n");
    expect(loadConfig(dir).sast.linkBudgetMs).toBe(5);
    expect(loadConfig(dir).sast.linkFanoutMax).toBe(3); // one key set, the other defaulted
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  linkFanoutMax: 5\n");
    expect(loadConfig(dir).sast.linkFanoutMax).toBe(5);
  });
  it("secrets config block (FP tuning S2 / S4): defaults, overrides and validation", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    expect(loadConfig(dir).secrets).toEqual({ testSeverity: "low", valueAllowPatterns: [...DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS] });
    writeFileSync(join(dir, "scanx.yaml"), "secrets:\n  testSeverity: medium\n  valueAllowPatterns: ['^ref:']\n");
    expect(loadConfig(dir).secrets).toEqual({ testSeverity: "medium", valueAllowPatterns: ["^ref:"] });
    for (const bad of ["secrets:\n  testSeverity: urgent\n", "secrets:\n  valueAllowPatterns: '^a'\n", "secrets:\n  valueAllowPatterns: ['(']\n", "secrets: [1]\n"]) {
      writeFileSync(join(dir, "scanx.yaml"), bad);
      expect(() => loadConfig(dir), bad).toThrow(/secrets/);
    }
  });
  it("accepts sast.linkFanoutMax 0 (fan-out off) but rejects negative, fractional or non-finite", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    // 0 is a MEANINGFUL value here — it disables dispatch fan-out — unlike the
    // budget above, where 0 would silently disarm a warning.
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  linkFanoutMax: 0\n");
    expect(loadConfig(dir).sast.linkFanoutMax).toBe(0);
    for (const bad of ["-1", "1.5", "abc", ".inf", ".nan"]) {
      writeFileSync(join(dir, "scanx.yaml"), `sast:\n  linkFanoutMax: ${bad}\n`);
      expect(() => loadConfig(dir)).toThrow(/linkFanoutMax/);
    }
  });
  it("accepts sast.linkRawWidthMax 0 (no raw bound) but rejects negative, fractional or non-finite", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  linkRawWidthMax: 0\n");
    expect(loadConfig(dir).sast.linkRawWidthMax).toBe(0);
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  linkRawWidthMax: 20\n");
    expect(loadConfig(dir).sast.linkRawWidthMax).toBe(20);
    expect(loadConfig(dir).sast.linkFanoutMax).toBe(3); // sibling key still defaulted
    for (const bad of ["-1", "1.5", "abc", ".inf", ".nan"]) {
      writeFileSync(join(dir, "scanx.yaml"), `sast:\n  linkRawWidthMax: ${bad}\n`);
      expect(() => loadConfig(dir)).toThrow(/linkRawWidthMax/);
    }
  });
  it("accepts a boolean sast.views.modelSourceWhenUnlinked and rejects anything else (views depth)", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  views:\n    modelSourceWhenUnlinked: false\n");
    expect(loadConfig(dir).sast.views).toEqual({ modelSourceWhenUnlinked: false });
    for (const bad of ["no", "0", "[]"]) {
      writeFileSync(join(dir, "scanx.yaml"), `sast:\n  views:\n    modelSourceWhenUnlinked: ${bad}\n`);
      expect(() => loadConfig(dir)).toThrow(/modelSourceWhenUnlinked/);
    }
  });
  it("accepts a boolean sast.skipTests and rejects anything else", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  skipTests: false\n");
    expect(loadConfig(dir).sast.skipTests).toBe(false);
    for (const bad of ["no-thanks", "0", "[]"]) {
      writeFileSync(join(dir, "scanx.yaml"), `sast:\n  skipTests: ${bad}\n`);
      expect(() => loadConfig(dir)).toThrow(/skipTests/);
    }
  });
  it("sast.testDirs replaces the default test directory names and must be a list of names (Plan 8 Task 8)", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    writeFileSync(join(dir, "scanx.yaml"), "sast:\n  testDirs: [qa, e2e]\n");
    expect(loadConfig(dir).sast.testDirs).toEqual(["qa", "e2e"]);
    for (const bad of ["qa", "[1]", "[\"\"]", "[a/b]"]) {
      writeFileSync(join(dir, "scanx.yaml"), `sast:\n  testDirs: ${bad}\n`);
      expect(() => loadConfig(dir)).toThrow(/testDirs/);
    }
  });
  it("rejects a non-positive or non-finite sast.linkBudgetMs", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    for (const bad of ["0", "-1", "abc", ".inf"]) {
      writeFileSync(join(dir, "scanx.yaml"), `sast:\n  linkBudgetMs: ${bad}\n`);
      expect(() => loadConfig(dir)).toThrow(/linkBudgetMs/);
    }
  });
  it("ai config block defaults, merges and validates", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-"));
    expect(loadConfig(dir).ai).toEqual({ enabled: false, provider: "claude", batchSize: 10, timeoutMs: 60000 });
    writeFileSync(join(dir, "scanx.yaml"), "ai:\n  enabled: true\n  provider: openai-compatible\n  baseUrl: https://api.deepseek.com\n  demoteBelowConfidence: 0.3\n");
    const cfg = loadConfig(dir);
    expect(cfg.ai.provider).toBe("openai-compatible");
    expect(cfg.ai.demoteBelowConfidence).toBe(0.3);
    writeFileSync(join(dir, "scanx.yaml"), "ai:\n  provider: skynet\n");
    expect(() => loadConfig(dir)).toThrow(/provider/);
  });
});

describe("defaultConfigYaml", () => {
  it("comments the ai.model default with the actual claude provider default (claude-opus-5)", () => {
    const yaml = defaultConfigYaml();
    expect(yaml).toContain("claude-opus-5");
    expect(yaml).not.toContain("claude-sonnet-4-5");
  });
});

describe("history config (scan history)", () => {
  it("defaults: on (enabled unset), schema scanx, 5000 ms connect timeout, no URL, no path; host / port / database unset (so: the built-in database)", () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-hist-")));
    expect(cfg.history).toEqual({ schema: "scanx", connectTimeoutMs: 5000 });
    expect(DEFAULT_HISTORY).toMatchObject({ host: "localhost", port: 5432, database: "postgres" });
  });
  it("reads every history key", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-hist-"));
    writeFileSync(join(dir, "scanx.yaml"), [
      "history:",
      "  enabled: false",
      "  dbUrl: postgres://u:p@localhost:5432/scans",
      "  host: db.internal",
      "  port: 5433",
      "  database: scans",
      "  project: acme/shop",
      "  repoId: '1234'",
      "  mainBranch: trunk",
      "  schema: scan_hist",
      "  connectTimeoutMs: 2000",
    ].join("\n"));
    expect(loadConfig(dir).history).toEqual({
      enabled: false, dbUrl: "postgres://u:p@localhost:5432/scans", host: "db.internal", port: 5433, database: "scans",
      project: "acme/shop", repoId: "1234", mainBranch: "trunk", schema: "scan_hist", connectTimeoutMs: 2000,
    });
  });
  it("rejects an invalid schema name, timeout, port and enabled flag", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-hist-"));
    const bad = (body: string, re: RegExp) => {
      writeFileSync(join(dir, "scanx.yaml"), `history:\n  ${body}\n`);
      expect(() => loadConfig(dir)).toThrow(re);
    };
    bad("schema: \"bad-name; drop\"", /history.schema/);
    bad("connectTimeoutMs: 0", /history.connectTimeoutMs/);
    bad("port: 70000", /history.port/);
    bad("enabled: yes-please", /history.enabled/);
    bad("host: \"\"", /history.host/);
  });
  it("documents history in the default config", () => {
    expect(defaultConfigYaml()).toMatch(/history:.*on by default.*built-in database/s);
  });
});

describe("email config (report by email)", () => {
  it("defaults: skip no-reply recipients", () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-mail-")));
    expect(cfg.email).toEqual({ skipRecipients: ["noreply@*", "no-reply@*", "*@users.noreply.github.com"], timeoutMs: 30000,
      mode: "new-only", digest: "weekly", digestDay: "mon", digestHourUtc: 7, digestCatchUpHours: 24 });
  });
  it("adds scanx.yaml skipRecipients to the defaults", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-mail-"));
    writeFileSync(join(dir, "scanx.yaml"), "email:\n  skipRecipients: [\"bot@*\", \"*@ci.example.com\"]\n");
    expect(loadConfig(dir).email.skipRecipients).toEqual(
      ["noreply@*", "no-reply@*", "*@users.noreply.github.com", "bot@*", "*@ci.example.com"],
    );
  });
  it("rejects a skipRecipients that is not a list of non-empty strings", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-mail-"));
    writeFileSync(join(dir, "scanx.yaml"), "email:\n  skipRecipients: bot@x\n");
    expect(() => loadConfig(dir)).toThrow(/email.skipRecipients/);
    writeFileSync(join(dir, "scanx.yaml"), "email:\n  skipRecipients: [\"\"]\n");
    expect(() => loadConfig(dir)).toThrow(/email.skipRecipients/);
  });
  it("reads email.timeoutMs and rejects a non-positive one", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-mail-"));
    writeFileSync(join(dir, "scanx.yaml"), "email:\n  timeoutMs: 5000\n");
    expect(loadConfig(dir).email.timeoutMs).toBe(5000);
    writeFileSync(join(dir, "scanx.yaml"), "email:\n  timeoutMs: 0\n");
    expect(() => loadConfig(dir)).toThrow(/email.timeoutMs/);
  });
  it("documents email in the default config, with SMTP settings from the environment only", () => {
    expect(defaultConfigYaml()).toMatch(/email:.*SCANX_SMTP_HOST/s);
  });
});

describe("queue config (scan queue and worker)", () => {
  it("has defaults: nothing allowed, loopback listener", () => {
    const cfg = loadConfig(mkdtempSync(join(tmpdir(), "scanx-q-")));
    expect(cfg.queue).toEqual({
      workDir: ".scanx-work", concurrency: 2, pollMs: 5000, heartbeatMs: 10000, staleAfterMs: 60000,
      maxAttempts: 3, jobTimeoutMs: 3600000, graceMs: 300000, allowedRepos: [], deniedRepos: [], listenHost: "127.0.0.1",
      maxBodyBytes: 1048576, maxConnections: 64, killGraceMs: 5000, passEnv: [], allowedEmailDomains: [], logWarningsMax: 20,
    });
    expect(DEFAULT_QUEUE.allowedRepos).toEqual([]);
  });
  it("reads every key", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-q-"));
    writeFileSync(join(dir, "scanx.yaml"), [
      "queue:",
      "  workDir: /var/lib/scanx",
      "  concurrency: 4",
      "  pollMs: 1000",
      "  heartbeatMs: 2000",
      "  staleAfterMs: 30000",
      "  maxAttempts: 5",
      "  jobTimeoutMs: 60000",
      "  graceMs: 1000",
      "  allowedRepos: ['https://github.com/acme/*', 'https://dev.azure.com/acme/*']",
      "  deniedRepos: ['https://github.com/acme/scanner']",
      "  listenHost: 10.0.0.5",
      "  maxBodyBytes: 2048",
      "  killGraceMs: 100",
      "  maxConnections: 8",
      "  passEnv: [HTTPS_PROXY]",
      "  allowedEmailDomains: [Acme.COM, acme.co.uk]",
      "  listenPort: 8088",
      "  logWarningsMax: 0",
    ].join("\n"));
    expect(loadConfig(dir).queue).toEqual({
      workDir: "/var/lib/scanx", concurrency: 4, pollMs: 1000, heartbeatMs: 2000, staleAfterMs: 30000,
      maxAttempts: 5, jobTimeoutMs: 60000, graceMs: 1000,
      allowedRepos: ["https://github.com/acme/*", "https://dev.azure.com/acme/*"],
      deniedRepos: ["https://github.com/acme/scanner"], listenHost: "10.0.0.5", maxBodyBytes: 2048,
      killGraceMs: 100, maxConnections: 8, passEnv: ["HTTPS_PROXY"], allowedEmailDomains: ["acme.com", "acme.co.uk"],
      listenPort: 8088, logWarningsMax: 0,
    });
  });
  it("rejects bad values, naming the key", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-q-"));
    const bad: [string, RegExp][] = [
      ["workDir: ''", /queue\.workDir/],
      ["concurrency: 0", /queue\.concurrency/],
      ["concurrency: 1.5", /queue\.concurrency/],
      ["pollMs: -1", /queue\.pollMs/],
      ["heartbeatMs: abc", /queue\.heartbeatMs/],
      ["staleAfterMs: 0", /queue\.staleAfterMs/],
      ["maxAttempts: 0", /queue\.maxAttempts/],
      ["jobTimeoutMs: 0", /queue\.jobTimeoutMs/],
      ["graceMs: -5", /queue\.graceMs/],
      ["allowedRepos: https://github.com/acme/*", /queue\.allowedRepos/],
      ["allowedRepos: ['']", /queue\.allowedRepos/],
      ["deniedRepos: https://github.com/acme/x", /queue\.deniedRepos/],
      ["deniedRepos: ['']", /queue\.deniedRepos/],
      ["listenHost: ''", /queue\.listenHost/],
      ["maxBodyBytes: 0", /queue\.maxBodyBytes/],
      ["killGraceMs: 0", /queue\.killGraceMs/],
      ["maxConnections: 0", /queue\.maxConnections/],
      ["passEnv: ['A B']", /queue\.passEnv/],
      ["allowedEmailDomains: [a@b.com]", /queue\.allowedEmailDomains/],
      ["allowedEmailDomains: example.com", /queue\.allowedEmailDomains/],
      ["listenPort: 0", /queue\.listenPort/],
      ["listenPort: 70000", /queue\.listenPort/],
      ["listenPort: '8088'", /queue\.listenPort/],
      ["logWarningsMax: -1", /queue\.logWarningsMax/],
    ];
    for (const [line, re] of bad) {
      writeFileSync(join(dir, "scanx.yaml"), `queue:\n  ${line}\n`);
      expect(() => loadConfig(dir), line).toThrow(re);
    }
  });
  it("accepts graceMs 0 (requeue immediately on stop)", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-q-"));
    writeFileSync(join(dir, "scanx.yaml"), "queue:\n  graceMs: 0\n");
    expect(loadConfig(dir).queue.graceMs).toBe(0);
  });
  it("documents the queue block, with secrets from the environment only", () => {
    const y = defaultConfigYaml();
    expect(y).toMatch(/# queue:/);
    for (const k of ["workDir", "concurrency", "pollMs", "heartbeatMs", "staleAfterMs", "maxAttempts", "jobTimeoutMs",
      "graceMs", "allowedRepos", "listenHost", "maxBodyBytes", "killGraceMs", "passEnv", "allowedEmailDomains", "maxConnections", "logWarningsMax"]) expect(y).toContain(`${k}:`);
    expect(y).toMatch(/SCANX_GITHUB_TOKEN/);
  });
});

describe("sast call-summary tuning (FP tuning R4 / R5 / R4a)", () => {
  const dir = (yaml?: string) => {
    const d = mkdtempSync(join(tmpdir(), "scanx-fp2-"));
    if (yaml !== undefined) writeFileSync(join(d, "scanx.yaml"), yaml);
    return d;
  };
  it("defaults: no configured guards, the executors' lookup names, the default summary rounds", () => {
    const s = loadConfig(dir()).sast;
    expect(s.taintGuards).toEqual({});
    expect(s.lookupCalls).toBeUndefined();
    expect(s.summaryRounds).toBe(DEFAULT_SUMMARY_ROUNDS);
  });
  it("reads guards per category, a lookup regex and the rounds", () => {
    const s = loadConfig(dir("sast:\n  taintGuards:\n    ssrf: [requireSafeTarget]\n  lookupCalls: '^(find\\w*)$'\n  summaryRounds: 2\n")).sast;
    expect(s.taintGuards).toEqual({ ssrf: ["requireSafeTarget"] });
    expect(new RegExp(s.lookupCalls!).test("findByCode")).toBe(true);
    expect(s.summaryRounds).toBe(2);
  });
  it("rejects malformed values", () => {
    expect(() => loadConfig(dir("sast:\n  taintGuards: [requireSafeTarget]\n"))).toThrow(/sast\.taintGuards/);
    expect(() => loadConfig(dir("sast:\n  taintGuards:\n    ssrf: requireSafeTarget\n"))).toThrow(/sast\.taintGuards/);
    expect(() => loadConfig(dir("sast:\n  taintGuards:\n    ssrf: ['a.b()']\n"))).toThrow(/sast\.taintGuards/);
    expect(() => loadConfig(dir("sast:\n  lookupCalls: '('\n"))).toThrow(/sast\.lookupCalls/);
    expect(() => loadConfig(dir("sast:\n  summaryRounds: 0\n"))).toThrow(/sast\.summaryRounds/);
  });
  it("lookupCalls may be given per language, and each is validated", () => {
    expect(loadConfig(dir("sast:\n  lookupCalls:\n    java: 'find\\w*'\n")).sast.lookupCalls).toEqual({ java: "find\\w*" });
    expect(() => loadConfig(dir("sast:\n  lookupCalls:\n    java: '('\n"))).toThrow(/sast\.lookupCalls/);
  });
  it("the default scanx.yaml documents them", () => {
    const y = defaultConfigYaml();
    for (const k of ["lookupCalls:", "taintGuards:", "summaryRounds:"]) expect(y).toContain(k);
  });
});
