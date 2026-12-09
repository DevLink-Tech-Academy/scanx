import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { parse } from "yaml";
import { SMTPServer } from "smtp-server";
import { loadConfig } from "@scanx-sec/core";
import { parseEnvFile } from "../src/queue/env-file.js";
import { AnswersPrompter, SetupCancelled, type Prompter } from "../src/setup/prompt.js";
import { gitCheckEnv, runSetup, runSetupCheck, type SetupDeps } from "../src/setup/wizard.js";
import { parseDbUrl } from "../src/setup/db.js";

const GH = "ghp_wizardtoken_0123456789abcdef";
const AZ = "azdo_wizard_pat_0123456789abcdef";
const SMTP_PW = "smtp-relay-pass-42";
const DB_PW = "worker-db-pass-77";

let smtp: SMTPServer;
let smtpPort: number;
const inbox: { to: string[] }[] = [];
let deadPort: number;

function bareRepo(): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-wiz-git-"));
  const work = join(root, "work");
  const bare = join(root, "origin.git");
  const g = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@x.test", "-c", "commit.gpgsign=false", ...a], { cwd, stdio: "pipe" });
  execFileSync("git", ["init", "-q", "--bare", "-b", "main", bare]);
  execFileSync("git", ["init", "-q", "-b", "main", work]);
  writeFileSync(join(work, "a.txt"), "one\n");
  g(work, "add", ".");
  g(work, "commit", "-q", "-m", "one");
  g(work, "push", "-q", bare, "main");
  return bare;
}

beforeAll(async () => {
  smtp = new SMTPServer({
    hideSTARTTLS: true, allowInsecureAuth: true, logger: false,
    onAuth(auth, _s, cb) {
      if (auth.password === SMTP_PW) cb(null, { user: auth.username });
      else cb(new Error("535 authentication failed"));
    },
    onData(stream, session, cb) {
      stream.on("data", () => {});
      stream.on("end", () => { inbox.push({ to: session.envelope.rcptTo.map((r) => r.address) }); cb(); });
    },
  });
  await new Promise<void>((r) => smtp.listen(0, "127.0.0.1", r));
  smtpPort = (smtp.server.address() as AddressInfo).port;
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  deadPort = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
});
afterAll(() => new Promise<void>((r) => smtp.close(() => r())));

interface Harness { deps: SetupDeps; out: string[]; calls: { cmd: string; args: string[] }[] }
function harness(answers: Record<string, unknown>, env: Record<string, string | undefined> = {}, bare = bareRepo(), wrap?: (p: Prompter) => Prompter): Harness {
  const out: string[] = [];
  const calls: { cmd: string; args: string[] }[] = [];
  const base = new AnswersPrompter(answers, env, (l) => out.push(l));
  return {
    out, calls,
    deps: {
      prompter: wrap ? wrap(base) : base,
      env: { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, ...env },
      hostPlatform: process.platform, isRoot: false, cwd: tmpdir(),
      exec: async (cmd, args) => { calls.push({ cmd, args }); return { stdout: cmd === "systemctl" ? "active\n" : "", stderr: "" }; },
      service: { nodePath: process.execPath, mainJs: "/opt/scanx/packages/cli/dist/main.js", repoRoot: "/opt/scanx" },
      gitRemoteOverride: () => pathToFileURL(bare).href,
    },
  };
}

function baseAnswers(dir: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    platform: "systemd", installDir: dir, workDir: ".scanx-work", serviceName: "scanx-worker", serviceAccount: "scanx",
    envFile: join(dir, "worker.env"),
    db: { host: "127.0.0.1", port: deadPort, database: "postgres", schema: "scanx", createRoles: false, workerUser: "scanx_worker", workerPassword: DB_PW, continue: true },
    repos: { github: ["acme"], azdo: ["contoso", "fabrikam/Mobile Apps"], extra: ["https://gitlab.example.com/team/*"], githubToken: GH, azdoToken: AZ, testUrl: "https://github.com/acme/app" },
    smtp: { enabled: true, host: "127.0.0.1", port: smtpPort, tls: "off", user: "relay", password: SMTP_PW, from: "scanx@acme.test", sendTest: true, testTo: "ops@acme.test" },
    email: { allowedDomains: ["acme.test"], mode: "new-only", digest: "weekly" },
    // Nothing listens on deadPort: the webhook check fails (no worker is running in these tests).
    webhooks: { enabled: true, port: deadPort, listenHost: "127.0.0.1", publicHost: "scanx.acme.test" },
    service: { install: false }, checks: { run: false },
    ...extra,
  };
}

describe("scanx setup (answers file)", { timeout: 120_000 }, () => {
  it("writes scanx.yaml (no secrets) and the env file; secrets never reach the output", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const h = harness(baseAnswers(dir));
    const code = await runSetup({ yes: true }, h.deps);
    const text = h.out.join("\n");
    expect(code, text).toBe(0);

    const yamlText = readFileSync(join(dir, "scanx.yaml"), "utf8");
    const cfg = loadConfig(dir);
    expect(cfg.queue.allowedRepos).toEqual([
      "https://github.com/acme/**", "https://dev.azure.com/contoso/**", "https://dev.azure.com/fabrikam/Mobile%20Apps/**",
      "https://gitlab.example.com/team/*",
    ]);
    expect(cfg.queue.allowedEmailDomains).toEqual(["acme.test"]);
    expect(cfg.queue.listenPort).toBe(deadPort);
    expect(cfg.queue.listenHost).toBe("127.0.0.1");
    expect(cfg.queue.workDir).toBe(".scanx-work");
    expect(cfg.email.mode).toBe("new-only");
    expect(cfg.email.digest).toBe("weekly");
    expect(cfg.history.schema).toBe("scanx");

    const env = parseEnvFile(readFileSync(join(dir, "worker.env"), "utf8"));
    expect(parseDbUrl(env.SCANX_DB_URL!)).toMatchObject({ host: "127.0.0.1", port: deadPort, user: "scanx_worker", password: DB_PW });
    expect(env).toMatchObject({
      SCANX_GITHUB_TOKEN: GH, SCANX_AZDO_TOKEN: AZ, SCANX_SMTP_HOST: "127.0.0.1", SCANX_SMTP_PORT: String(smtpPort), SCANX_SMTP_TLS: "off",
      SCANX_SMTP_USER: "relay", SCANX_SMTP_PASSWORD: SMTP_PW, SCANX_SMTP_FROM: "scanx@acme.test",
    });
    for (const k of ["SCANX_GITHUB_WEBHOOK_SECRET", "SCANX_AZDO_HOOK_USER", "SCANX_AZDO_HOOK_PASSWORD"]) expect(env[k]).toMatch(/^[A-Za-z0-9_-]{12,}$/);

    for (const secret of [GH, AZ, SMTP_PW, DB_PW, ...Object.values(env).filter((v) => v.length > 20)]) {
      expect(yamlText).not.toContain(secret);
    }
    for (const secret of [GH, AZ, SMTP_PW, DB_PW, encodeURIComponent(DB_PW)]) expect(text).not.toContain(secret);
    // The generated webhook secrets must be copied into GitHub / Azure DevOps: shown exactly once, in the store-now block.
    expect(text.split(env.SCANX_GITHUB_WEBHOOK_SECRET!).length - 1).toBe(1);
    expect(text).toMatch(/store (these|them) now/i);
    expect(text).toContain("https://scanx.acme.test/hooks/github");
    expect(text).toContain("https://scanx.acme.test/hooks/azdo");
    // Live checks ran: git ok, smtp ok, test mail sent, database failed (nothing listening) but continued.
    expect(text).toMatch(/git\s+ok/);
    expect(text).toMatch(/smtp\s+ok/);
    expect(text).toMatch(/database\s+FAILED/);
    expect(inbox.at(-1)!.to).toEqual(["ops@acme.test"]);
  });

  it("re-run: unknown yaml keys, comments and env variables are kept; secrets not given are kept and not re-shown", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const first = harness(baseAnswers(dir));
    expect(await runSetup({ yes: true }, first.deps)).toBe(0);
    const envPath = join(dir, "worker.env");
    const before = parseEnvFile(readFileSync(envPath, "utf8"));
    writeFileSync(join(dir, "scanx.yaml"), `# ops notes\ncustom:\n  keep: 1\n${readFileSync(join(dir, "scanx.yaml"), "utf8")}`);
    writeFileSync(envPath, `${readFileSync(envPath, "utf8")}HTTPS_PROXY=http://proxy:3128\n`);

    const a = baseAnswers(dir);
    const db = { ...(a.db as Record<string, unknown>) };
    delete db.workerPassword;
    delete db.host;
    delete db.port;
    const repos = { ...(a.repos as Record<string, unknown>) };
    delete repos.githubToken;
    delete repos.azdoToken;
    delete repos.github;
    const smtpA = { ...(a.smtp as Record<string, unknown>), sendTest: false };
    delete smtpA.password;
    const again = harness({ ...a, db, repos, smtp: smtpA });
    const code = await runSetup({ yes: true }, again.deps);
    expect(code, again.out.join("\n")).toBe(0);

    const yamlText = readFileSync(join(dir, "scanx.yaml"), "utf8");
    expect(yamlText).toContain("# ops notes");
    expect(parse(yamlText).custom).toEqual({ keep: 1 });
    // Defaults came from the existing files: the GitHub org is still allowed.
    expect(loadConfig(dir).queue.allowedRepos).toContain("https://github.com/acme/**");
    const after = parseEnvFile(readFileSync(envPath, "utf8"));
    expect(after.HTTPS_PROXY).toBe("http://proxy:3128");
    for (const k of ["SCANX_DB_URL", "SCANX_GITHUB_TOKEN", "SCANX_AZDO_TOKEN", "SCANX_SMTP_PASSWORD", "SCANX_GITHUB_WEBHOOK_SECRET", "SCANX_AZDO_HOOK_PASSWORD"]) {
      expect(after[k], k).toBe(before[k]);
    }
    expect(again.out.join("\n")).not.toContain(before.SCANX_GITHUB_WEBHOOK_SECRET!);
  });

  it("Ctrl-C (a cancelled question) writes nothing and exits 130", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const cancelAt = (key: string) => (p: Prompter): Prompter => {
      const guard = <T extends unknown[], R>(f: (...a: T) => Promise<R>) => async (...a: T) => {
        if ((a[0] as { key: string }).key === key) throw new SetupCancelled();
        return f(...a);
      };
      return {
        interactive: p.interactive, preset: (k) => p.preset(k), say: (l) => p.say(l), close: () => p.close(),
        text: guard(p.text.bind(p)), secret: guard(p.secret.bind(p)), confirm: guard(p.confirm.bind(p)),
        choice: guard(p.choice.bind(p)) as Prompter["choice"], list: guard(p.list.bind(p)),
      };
    };
    for (const key of ["db.schema", "smtp.password", "webhooks.publicHost", "confirm"]) {
      const h = harness(baseAnswers(dir), {}, undefined, cancelAt(key));
      expect(await runSetup({ yes: false }, h.deps), key).toBe(130);
      expect(existsSync(join(dir, "scanx.yaml")), key).toBe(false);
      expect(existsSync(join(dir, "worker.env")), key).toBe(false);
      expect(h.out.join("\n")).toMatch(/nothing was written/);
    }
  });

  it("declining the summary writes nothing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const h = harness(baseAnswers(dir, { confirm: false }));
    expect(await runSetup({ yes: false }, h.deps)).toBe(1);
    expect(existsSync(join(dir, "scanx.yaml"))).toBe(false);
    expect(existsSync(join(dir, "worker.env"))).toBe(false);
  });

  it("a failed live check stops the answers run unless its continue key says otherwise", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const a = baseAnswers(dir);
    const h = harness({ ...a, smtp: { ...(a.smtp as object), password: "wrong-password-9" } });
    expect(await runSetup({ yes: true }, h.deps)).toBe(1);
    expect(h.out.join("\n")).not.toContain("wrong-password-9");
    expect(existsSync(join(dir, "scanx.yaml"))).toBe(false);
  });

  it("an invalid answer is an error naming the key; nothing written", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const a = baseAnswers(dir);
    const h = harness({ ...a, db: { ...(a.db as object), schema: "Bad-Schema" } });
    expect(await runSetup({ yes: true }, h.deps)).toBe(2);
    expect(h.out.join("\n")).toMatch(/db\.schema/);
    expect(existsSync(join(dir, "scanx.yaml"))).toBe(false);
  });

  it("installs the service with the chosen options, then runs the checks", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const out = mkdtempSync(join(tmpdir(), "scanx-wiz-unit-"));
    const h = harness(baseAnswers(dir, { service: { install: true, out }, checks: { run: true } }));
    h.deps.hostPlatform = "linux";
    const code = await runSetup({ yes: true }, h.deps);
    const text = h.out.join("\n");
    const unit = readFileSync(join(out, "scanx-worker.service"), "utf8");
    expect(unit).toContain("User=scanx");
    expect(unit).toMatch(/^EnvironmentFile=.*worker\.env"?$/m);
    expect(h.calls).toContainEqual({ cmd: "systemctl", args: ["enable", "--now", "scanx-worker"] });
    expect(h.calls).toContainEqual({ cmd: "systemctl", args: ["is-active", "scanx-worker"] });
    expect(text).toMatch(/service\s+ok/);
    // The database is unreachable in this test, so the final checks fail.
    expect(code).toBe(1);
  });
});

describe("scanx setup (review fixes)", { timeout: 120_000 }, () => {
  it("an answers file without --yes (and without confirm: true) writes nothing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const h = harness(baseAnswers(dir));
    expect(await runSetup({ yes: false }, h.deps)).toBe(1);
    expect(existsSync(join(dir, "scanx.yaml"))).toBe(false);
    expect(h.out.join("\n")).toMatch(/--yes/);
    const ok = harness(baseAnswers(dir, { confirm: true }));
    expect(await runSetup({ yes: false }, ok.deps)).toBe(0);
    expect(existsSync(join(dir, "scanx.yaml"))).toBe(true);
  });

  it("Ctrl-C after the files were written says what was written, not 'nothing was written'", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const h = harness(baseAnswers(dir), {}, undefined, (p) => ({
      interactive: p.interactive, preset: (k) => p.preset(k), say: (l) => p.say(l), close: () => p.close(),
      text: p.text.bind(p), secret: p.secret.bind(p), choice: p.choice.bind(p) as Prompter["choice"], list: p.list.bind(p),
      confirm: async (a) => { if (a.key === "service.install") throw new SetupCancelled(); return p.confirm(a); },
    }));
    expect(await runSetup({ yes: true }, h.deps)).toBe(130);
    const text = h.out.join("\n");
    expect(text).not.toMatch(/nothing was written/);
    expect(text).toMatch(/stopped after writing/);
    expect(existsSync(join(dir, "scanx.yaml"))).toBe(true);
  });

  it("re-run with email switched off removes the SMTP variables and turns the digest off", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    expect(await runSetup({ yes: true }, harness(baseAnswers(dir)).deps)).toBe(0);
    const h = harness(baseAnswers(dir, { smtp: { enabled: false } }));
    expect(await runSetup({ yes: true }, h.deps)).toBe(0);
    const env = parseEnvFile(readFileSync(join(dir, "worker.env"), "utf8"));
    expect(Object.keys(env).filter((k) => k.startsWith("SCANX_SMTP_"))).toEqual([]);
    expect(env.SCANX_GITHUB_TOKEN).toBe(GH);
    expect(loadConfig(dir).email.digest).toBe("off");
  });

  it("an optional answer can be cleared with '-' (SMTP user)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    expect(await runSetup({ yes: true }, harness(baseAnswers(dir)).deps)).toBe(0);
    const a = baseAnswers(dir);
    const smtpA = { ...(a.smtp as Record<string, unknown>), user: "-", sendTest: false };
    delete smtpA.password;
    // Without a login the relay check still passes (the fake relay does not demand auth).
    const h = harness({ ...a, smtp: smtpA });
    expect(await runSetup({ yes: true }, h.deps), h.out.join("\n")).toBe(0);
    const env = parseEnvFile(readFileSync(join(dir, "worker.env"), "utf8"));
    expect(env.SCANX_SMTP_USER).toBeUndefined();
    expect(env.SCANX_SMTP_PASSWORD).toBeUndefined();
  });

  it("an absolute queue.workDir is created where it says, not inside the worker directory", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const work = join(mkdtempSync(join(tmpdir(), "scanx-wiz-work-")), "mirrors-here");
    expect(await runSetup({ yes: true }, harness(baseAnswers(dir, { workDir: work })).deps)).toBe(0);
    expect(existsSync(work)).toBe(true);
    expect(loadConfig(dir).queue.workDir).toBe(work);
  });

  it("docker: the compose file uses the external database and nobody is told to overwrite .env", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const h = harness(baseAnswers(dir, { platform: "docker", envFile: join(dir, ".env"), service: { install: true } }));
    expect(await runSetup({ yes: true }, h.deps)).toBe(0);
    const compose = readFileSync(join(dir, "docker-compose.yml"), "utf8");
    expect(compose).not.toMatch(/^\s+postgres:/m);
    expect(compose).not.toContain("depends_on");
    const text = h.out.join("\n");
    expect(text).not.toMatch(/copy \.env\.example/);
    expect(text).toContain("docker compose up -d --build");
    expect(parseEnvFile(readFileSync(join(dir, ".env"), "utf8")).SCANX_GITHUB_TOKEN).toBe(GH);
  });

  it("a file-system problem is found before anything is written (the database included)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const h = harness(baseAnswers(dir, { serviceAccount: "NT SERVICE\\missing" }));
    h.deps.hostPlatform = "win32";
    h.deps.exec = async (cmd) => {
      if (cmd === "icacls") throw new Error("icacls failed: No mapping between account names and security IDs was done.");
      return { stdout: "", stderr: "" };
    };
    expect(await runSetup({ yes: true }, h.deps)).toBe(2);
    expect(h.out.join("\n")).toMatch(/nothing was written/);
    expect(existsSync(join(dir, "scanx.yaml"))).toBe(false);
    expect(existsSync(join(dir, "worker.env"))).toBe(false);
  });
});

describe("scanx setup --check", { timeout: 60_000 }, () => {
  it("prints a pass/fail table against the existing files; exit 1 when any check fails", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const h = harness(baseAnswers(dir));
    expect(await runSetup({ yes: true }, h.deps)).toBe(0);
    const c = harness({});
    const code = await runSetupCheck({ platform: "systemd", installDir: dir, envFile: join(dir, "worker.env"), name: "scanx-worker", repo: "https://github.com/acme/app" }, c.deps);
    const text = c.out.join("\n");
    expect(text).toMatch(/config\s+ok/);
    expect(text).toMatch(/database\s+FAILED/);
    expect(text).toMatch(/git\s+ok/);
    expect(text).toMatch(/smtp\s+ok/);
    expect(text).toMatch(/service\s+ok/);
    expect(text).toMatch(/webhook\s+FAILED/);
    expect(code).toBe(1);
    for (const s of [GH, AZ, SMTP_PW, DB_PW]) expect(text).not.toContain(s);
  });

  it("--repo tests git with the env file's tokens, per-owner ones included, never the caller's own", () => {
    const env = gitCheckEnv(
      { PATH: "/usr/bin", SCANX_GITHUB_TOKEN: "callers", SCANX_GITHUB_TOKEN_ACME: "callers-acme" },
      { SCANX_GITHUB_TOKEN: "file-shared", SCANX_GITHUB_TOKEN_EXAMPLELABS: "file-labs", SCANX_AZDO_TOKEN_CONTOSO: "file-az", SCANX_DB_URL: "x" },
    );
    expect(env).toEqual({
      PATH: "/usr/bin", SCANX_GITHUB_TOKEN: "file-shared", SCANX_GITHUB_TOKEN_EXAMPLELABS: "file-labs", SCANX_AZDO_TOKEN_CONTOSO: "file-az",
    });
  });

  it("a missing env file is a failed check, not a crash", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-"));
    const c = harness({});
    expect(await runSetupCheck({ platform: "systemd", installDir: dir, envFile: join(dir, "none.env"), name: "scanx-worker" }, c.deps)).toBe(1);
    expect(c.out.join("\n")).toMatch(/env file\s+FAILED/);
  });
});

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
(TEST_DB_URL ? describe : describe.skip)("scanx setup creates the database roles (real PostgreSQL)", { timeout: 120_000 }, () => {
  it("owner login used once; roles created; worker URL works; passwords shown once; cancelled run creates nothing", async () => {
    const tag = `${process.pid}_${randomBytes(3).toString("hex")}`;
    const schema = `scanx_wiz_${tag}`;
    const roles = { worker: `wzw_${tag}`, ci: `wzc_${tag}`, submit: `wzs_${tag}`, triage: `wzt_${tag}` };
    const owner = parseDbUrl(TEST_DB_URL!)!;
    const admin = new pg.Client({ connectionString: TEST_DB_URL });
    await admin.connect();
    try {
      const dir = mkdtempSync(join(tmpdir(), "scanx-wiz-db-"));
      const answers = (extra: Record<string, unknown> = {}) => baseAnswers(dir, {
        db: {
          host: owner.host, port: owner.port, database: owner.database, schema, createRoles: true, ownerUser: owner.user,
          generatePasswords: true, roles,
        },
        ...extra,
      });
      // Cancelled at the confirm: no role, no schema.
      const cancelled = harness(answers({ confirm: false }), { SCANX_SETUP_DB_OWNER_PASSWORD: owner.password });
      expect(await runSetup({ yes: false }, cancelled.deps)).toBe(1);
      expect((await admin.query("SELECT count(*)::int AS n FROM pg_roles WHERE rolname = ANY($1)", [Object.values(roles)])).rows[0].n).toBe(0);
      expect((await admin.query("SELECT count(*)::int AS n FROM pg_namespace WHERE nspname = $1", [schema])).rows[0].n).toBe(0);

      // A file-system problem found by the pre-flight: the database is not touched.
      const blocked = harness(answers(), { SCANX_SETUP_DB_OWNER_PASSWORD: owner.password });
      blocked.deps.hostPlatform = "win32";
      blocked.deps.exec = async (cmd) => { if (cmd === "icacls") throw new Error("icacls failed"); return { stdout: "", stderr: "" }; };
      expect(await runSetup({ yes: true }, blocked.deps)).toBe(2);
      expect((await admin.query("SELECT count(*)::int AS n FROM pg_roles WHERE rolname = ANY($1)", [Object.values(roles)])).rows[0].n).toBe(0);

      const h = harness(answers(), { SCANX_SETUP_DB_OWNER_PASSWORD: owner.password });
      const code = await runSetup({ yes: true }, h.deps);
      const text = h.out.join("\n");
      expect(code, text).toBe(0);
      const env = parseEnvFile(readFileSync(join(dir, "worker.env"), "utf8"));
      const w = parseDbUrl(env.SCANX_DB_URL!)!;
      expect(w.user).toBe(roles.worker);
      expect(text).toMatch(/database\s+ok/);
      // The CI password is printed once (it goes into the CI secret store), the worker's is not printed at all.
      const ci = new RegExp(`${roles.ci}\\s+(\\S+)`).exec(text)?.[1];
      expect(ci).toMatch(/^[A-Za-z0-9_-]{32}$/);
      expect(text.split(ci!).length - 1).toBe(1);
      expect(text).not.toContain(w.password);
      const c = new pg.Client({ connectionString: `postgres://${roles.ci}:${ci}@${owner.host}:${owner.port}/${owner.database}` });
      await c.connect();
      await c.end();
      expect(readFileSync(join(dir, "scanx.yaml"), "utf8")).toContain(`schema: ${schema}`);
    } finally {
      await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      for (const r of Object.values(roles)) {
        await admin.query(`DROP OWNED BY "${r}"`).catch(() => {});
        await admin.query(`DROP ROLE IF EXISTS "${r}"`).catch(() => {});
      }
      await admin.end();
    }
  });
});
