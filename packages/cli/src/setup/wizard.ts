import { randomBytes } from "node:crypto";
import { chownSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parse } from "yaml";
import { DEFAULT_EMAIL, DEFAULT_HISTORY, DEFAULT_QUEUE, loadConfig, loadConfigFile } from "@scanx-sec/core";
import { maskUrl, pgConfig } from "@scanx-sec/history";
import { loadEnvFile } from "../queue/env-file.js";
import { normalizeRepoUrl, repoAllowed } from "../queue/repo-url.js";
import { runService, SERVICE_NAME, type ServicePlatform } from "../queue/service.js";
import {
  checkConfig, checkDb, checkEnvFile, checkGit, checkService, checkSmtp, checkWebhook, formatChecks, sendTestMail, type CheckResult,
} from "./checks.js";
import { DEFAULT_ROLES, generatePassword, parseDbUrl, ROLE_KEYS, setupRoles, workerDbUrl, type RoleKey, type RoleNames } from "./db.js";
import { mergeScanxYaml, serializeEnv, writeEnvFile, writeFileAtomic, type Exec } from "./files.js";
import { SetupCancelled, type Prompter } from "./prompt.js";

/** `git ls-remote` timeout of the setup check (a default of the check, not a scan tunable). */
const GIT_CHECK_TIMEOUT_MS = 60_000;
/** Bytes of randomness in generated webhook secrets (base64url). */
const WEBHOOK_SECRET_BYTES = 32;
const HOOK_USER_BYTES = 9;
const DEFAULT_WEBHOOK_PORT = 8088;
const DEFAULT_SMTP_PORT = 2525;
const MIN_TYPED_PASSWORD = 12;

export interface SetupDeps {
  prompter: Prompter;
  /** The process environment (answers-file secrets, PATH for git). */
  env: Record<string, string | undefined>;
  hostPlatform: NodeJS.Platform;
  /** POSIX root (the env file is then chowned to the service account). */
  isRoot: boolean;
  cwd: string;
  exec: Exec;
  /** For `scanx service install`: node, the CLI entry and the repository root. */
  service: { nodePath: string; mainJs: string; repoRoot: string };
  /** Tests only: where the git check fetches from (as GitWorkspace's option); never from answers. */
  gitRemoteOverride?: (url: string) => string;
}

export interface SetupOptions {
  /** Skip the summary's confirmation (`--yes`). */
  yes: boolean;
}

/** A failed live check the operator chose not to continue past. */
class Stop extends Error {}

const PLATFORMS = ["systemd", "windows", "docker"] as const;

export function platformDefaults(platform: ServicePlatform, cwd: string): { installDir: string; envFile: string; account: string } {
  if (platform === "windows") return { installDir: "C:\\ProgramData\\scanx", envFile: "C:\\ProgramData\\scanx\\worker.env", account: "" };
  if (platform === "docker") {
    const dir = join(cwd, "scanx-docker");
    return { installDir: dir, envFile: join(dir, ".env"), account: "" };
  }
  return { installDir: "/var/lib/scanx", envFile: "/etc/scanx/worker.env", account: "scanx" };
}

// --- validation -------------------------------------------------------------
const port = (v: string) => (/^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535 ? null : "expected a port number (1-65535)");
const schemaName = (v: string) => (/^[a-z_][a-z0-9_]*$/.test(v) ? null : "expected a lowercase identifier ([a-z_][a-z0-9_]*)");
const roleName = (v: string) => (/^[a-z_][a-z0-9_]{0,62}$/.test(v) ? null : "expected a lowercase identifier ([a-z_][a-z0-9_]*)");
const serviceName = (v: string) => (SERVICE_NAME.test(v) ? null : "letters, digits, '.', '_' or '-' only");
const account = (v: string) => (/^[^"'\r\n:*?<>|]+$/.test(v) ? null : "not a valid account name");
const host = (v: string) => (/^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$|^[0-9a-fA-F:.]+$/.test(v)
  ? null : "not a valid host name");
const email = (v: string) => (/^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$/.test(v) ? null : "not an email address");
const domain = (v: string) => (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(v) ? null : "not an email domain (e.g. yourorg.com)");
const ghOrg = (v: string) => (/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(v) ? null : "not a GitHub organisation name");
const azdo = (v: string) => (/^[A-Za-z0-9][A-Za-z0-9-]*(?:\/[^/\\\s][^/\\]*)?$/.test(v) ? null : "expected <organisation> or <organisation>/<project>");
const pattern = (v: string) => {
  const n = normalizeRepoUrl(v);
  return "error" in n ? n.error : null;
};
const repoUrl = (v: string) => pattern(v);
const nonEmpty = (v: string) => (v.trim() ? null : "an answer is required");
const typedPassword = (v: string) => (/^[\x21-\x7e]+$/.test(v) && v.length >= MIN_TYPED_PASSWORD
  ? null : `at least ${MIN_TYPED_PASSWORD} printable ASCII characters, no spaces`);

/** The allowlist patterns the wizard writes for GitHub orgs and Azure DevOps orgs / projects. */
export function repoPatterns(github: string[], azure: string[], extra: string[]): string[] {
  return [
    ...github.map((o) => `https://github.com/${o}/**`),
    ...azure.map((a) => {
      const [org, project] = a.split(/\/(.*)/s);
      return project ? `https://dev.azure.com/${org}/${encodeURIComponent(project)}/**` : `https://dev.azure.com/${org}/**`;
    }),
    ...extra,
  ];
}

/** The inverse of repoPatterns, for re-runs: an existing allowlist as the three questions' defaults. */
function splitPatterns(patterns: string[]): { github: string[]; azure: string[]; extra: string[] } {
  const out = { github: [] as string[], azure: [] as string[], extra: [] as string[] };
  for (const p of patterns) {
    const gh = /^https:\/\/github\.com\/([^/]+)\/\*\*$/i.exec(p);
    const az = /^https:\/\/dev\.azure\.com\/([^/]+)(?:\/([^/]+))?\/\*\*$/i.exec(p);
    if (gh) out.github.push(gh[1]!);
    else if (az) out.azure.push(az[2] ? `${az[1]}/${decodeURIComponent(az[2])}` : az[1]!);
    else out.extra.push(p);
  }
  return out;
}

type Raw = Record<string, Record<string, unknown> | undefined>;
const rawStr = (raw: Raw, block: string, key: string) => {
  const v = raw[block]?.[key];
  return typeof v === "string" || typeof v === "number" ? String(v) : undefined;
};
const rawList = (raw: Raw, block: string, key: string) => {
  const v = raw[block]?.[key];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
};

interface Plan {
  platform: ServicePlatform;
  installDir: string;
  workDir: string;
  serviceName: string;
  account: string;
  envFile: string;
  existingYaml: string | null;
  existingEnvText: string | null;
  db: {
    host: string; port: number; database: string; schema: string; user: string; password: string;
    roles?: { ownerUrl: string; names: RoleNames; passwords: Partial<Record<RoleKey, string>> };
  };
  allowedRepos: string[];
  testUrl: string;
  tokens: { github: string; azure: string };
  smtp: null | { env: Record<string, string>; allowedDomains: string[]; mode: string; digest: string };
  webhooks: null | { port: number; listenHost: string; publicHost: string; secrets: Record<string, string>; generated: boolean };
  /** Variables of the existing env file to remove (email switched off, a token or login cleared). */
  cleared: string[];
}

const say = (p: Prompter, ...lines: string[]) => lines.forEach((l) => p.say(l));
const showCheck = (p: Prompter, r: CheckResult) => p.say(formatChecks([r]));

/** A failed live check: a person may continue; an answers file continues only with `<key>.continue: true`. */
async function afterCheck(p: Prompter, r: CheckResult, key: string): Promise<void> {
  showCheck(p, r);
  if (r.status !== "failed") return;
  if (!(await p.confirm({ key: `${key}.continue`, question: "  This check failed. Continue anyway?", default: false }))) {
    throw new Stop(`stopped after the failed ${r.name} check`);
  }
}

/** `scanx setup`: every question first, a summary, and only after confirmation any write. Exit code. */
export async function runSetup(o: SetupOptions, d: SetupDeps): Promise<number> {
  const p = d.prompter;
  /** What apply() has changed so far (database, files): a later failure or Ctrl-C reports it. */
  const done: string[] = [];
  try {
    const plan = await ask(p, d);
    summary(p, plan);
    // An answers file writes only with --yes or "confirm": true (a missing key must not mean yes).
    if (!o.yes && !(await p.confirm({ key: "confirm", question: "Write these settings now?", default: p.interactive }))) {
      p.say(p.interactive ? "scanx setup: nothing was written."
        : "scanx setup: nothing was written (with --answers, pass --yes or set \"confirm\": true to write).");
      return 1;
    }
    return await apply(plan, d, done);
  } catch (err) {
    const after = done.length > 0 ? `stopped after writing: ${done.join("; ")}` : null;
    if (err instanceof SetupCancelled) {
      p.say(`\nscanx setup: cancelled — ${after ?? "nothing was written."}`);
      return 130;
    }
    if (err instanceof Stop) {
      p.say(`scanx setup: ${err.message} — ${after ?? "nothing was written."}`);
      return 1;
    }
    p.say(`scanx setup: ${maskUrl((err as Error)?.message ?? String(err))} — ${after ?? "nothing was written."}`);
    return 2;
  } finally {
    p.close();
  }
}

async function ask(p: Prompter, d: SetupDeps): Promise<Plan> {
  say(p, "scanx setup — configures this scan server. Nothing is written until you confirm the summary; Ctrl-C stops at any time.", "");

  // 1. Platform and locations.
  p.say("1/5 Platform");
  const detected: ServicePlatform = d.hostPlatform === "win32" ? "windows" : "systemd";
  const platform = await p.choice({ key: "platform", question: "Service platform", options: PLATFORMS, default: detected });
  const defs = platformDefaults(platform, d.cwd);
  const installDir = resolve(await p.text({ key: "installDir", question: "Worker directory (holds scanx.yaml; the service runs here)", default: defs.installDir }));
  const yamlPath = join(installDir, "scanx.yaml");
  const existingYaml = existsSync(yamlPath) ? readFileSync(yamlPath, "utf8") : null;
  let raw: Raw = {};
  if (existingYaml !== null) {
    try {
      raw = (parse(existingYaml) ?? {}) as Raw;
    } catch (err) {
      throw new Error(`${yamlPath} does not parse (${(err as Error).message}); fix or move it, then run setup again`);
    }
    p.say(`  found ${yamlPath}: its values are the defaults below`);
  }
  const workDir = await p.text({ key: "workDir", question: "Work directory for repo mirrors and checkouts (queue.workDir, relative to the worker directory)",
    default: rawStr(raw, "queue", "workDir") ?? DEFAULT_QUEUE.workDir });
  const name = await p.text({ key: "serviceName", question: "Service name", default: "scanx-worker", validate: serviceName });
  const acct = platform === "docker" ? "" : await p.text({
    key: "serviceAccount", question: platform === "windows" ? "Service account (Enter for LocalSystem; a gMSA / dedicated account is better)" : "Service account",
    default: defs.account, validate: account, optional: platform === "windows",
  });
  if (platform === "systemd" && d.isRoot && d.hostPlatform === "linux") {
    try {
      await d.exec("id", ["-u", acct]);
    } catch {
      throw new Stop(`the service account '${acct}' does not exist (create it: useradd --system --home-dir ${installDir} --shell /usr/sbin/nologin ${acct})`);
    }
  }
  const envFile = resolve(await p.text({ key: "envFile", question: "Secrets file (KEY=VALUE, readable by the service only)", default: defs.envFile }));
  let existingEnvText: string | null = null;
  let cur: Record<string, string> = {};
  if (existsSync(envFile)) {
    try {
      cur = loadEnvFile(envFile);
      existingEnvText = readFileSync(envFile, "utf8");
    } catch (err) {
      throw new Error(`${(err as Error).message} (run setup as root / Administrator to update it)`);
    }
    p.say(`  found ${envFile}: secrets already set are kept when you press Enter`);
  }

  // 2. Database.
  say(p, "", "2/5 Database (scan history and the scan queue; PostgreSQL)");
  const curDb = cur.SCANX_DB_URL ? parseDbUrl(cur.SCANX_DB_URL) : null;
  const dbHost = await p.text({ key: "db.host", question: "Database host", default: curDb?.host ?? rawStr(raw, "history", "host") ?? DEFAULT_HISTORY.host, validate: host });
  const dbPort = Number(await p.text({ key: "db.port", question: "Database port", default: String(curDb?.port ?? rawStr(raw, "history", "port") ?? DEFAULT_HISTORY.port), validate: port }));
  const database = await p.text({ key: "db.database", question: "Database name", default: curDb?.database ?? rawStr(raw, "history", "database") ?? DEFAULT_HISTORY.database });
  const schema = await p.text({ key: "db.schema", question: "Schema", default: rawStr(raw, "history", "schema") ?? DEFAULT_HISTORY.schema, validate: schemaName });
  const createRoles = await p.confirm({ key: "db.createRoles", question: "Create or update the scanx database roles now (needs the database owner's login, used once and never stored)?", default: !curDb });
  const names = Object.fromEntries(ROLE_KEYS.map((k) => {
    const v = p.preset(`db.roles.${k}`) ?? DEFAULT_ROLES[k];
    const e = roleName(v);
    if (e) throw new Error(`answers: db.roles.${k}: ${e}`);
    return [k, v];
  })) as unknown as RoleNames;
  let dbUser: string;
  let dbPassword: string;
  let roles: Plan["db"]["roles"];
  const dbTimeout = DEFAULT_HISTORY.connectTimeoutMs;
  if (createRoles) {
    let ownerUrl = "";
    let existing = new Set<string>();
    for (;;) {
      const ownerUser = await p.text({ key: "db.ownerUser", question: "Owner login (a role that may create roles, e.g. postgres)", default: "postgres" });
      const ownerPassword = await p.secret({ key: "db.ownerPassword", question: "Owner password", envVar: "SCANX_SETUP_DB_OWNER_PASSWORD", required: true });
      ownerUrl = workerDbUrl({ host: dbHost, port: dbPort, database, user: ownerUser, password: ownerPassword });
      const r = await ownerCheck(ownerUrl, names, dbTimeout);
      showCheck(p, r.result);
      if (r.result.status === "ok") {
        existing = r.existing;
        break;
      }
      if (!p.interactive || !(await p.confirm({ key: "db.retry", question: "  Try another owner login?", default: true }))) {
        throw new Stop("stopped: the owner login did not work");
      }
    }
    const generate = await p.confirm({ key: "db.generatePasswords", question: "Generate strong random passwords for the roles (shown once at the end)?", default: true });
    const passwords: Partial<Record<RoleKey, string>> = {};
    for (const k of ROLE_KEYS) {
      const exists = existing.has(names[k]);
      const keepWorker = k === "worker" && exists && curDb?.user === names.worker && !!curDb.password;
      const set = !exists || await p.confirm({ key: `db.resetPassword.${k}`, question: `Role ${names[k]} exists: set a new password?`, default: k === "worker" && !keepWorker });
      if (!set) continue;
      passwords[k] = generate ? generatePassword() : await p.secret({ key: `db.passwords.${k}`, question: `Password for ${names[k]}`, required: true });
      if (!generate) {
        const e = typedPassword(passwords[k]!);
        if (e) throw new Error(`db.passwords.${k}: ${e}`);
      }
    }
    dbUser = names.worker;
    dbPassword = passwords.worker ?? (curDb?.user === names.worker ? curDb.password : "");
    if (!dbPassword) {
      dbPassword = await p.secret({ key: "db.workerPassword", question: `Current password of ${names.worker}`, envVar: "SCANX_SETUP_DB_WORKER_PASSWORD", required: true });
    }
    roles = { ownerUrl, names, passwords };
    p.say("  the roles are created after you confirm the summary");
  } else {
    dbUser = await p.text({ key: "db.workerUser", question: "Worker database login", default: curDb?.user || names.worker });
    dbPassword = await p.secret({ key: "db.workerPassword", question: "Worker database password", envVar: "SCANX_SETUP_DB_WORKER_PASSWORD", current: curDb?.password || undefined, required: true });
    await afterCheck(p, await checkDb(workerDbUrl({ host: dbHost, port: dbPort, database, user: dbUser, password: dbPassword }), schema, dbTimeout), "db");
  }

  // 3. Repositories.
  say(p, "", "3/5 Repositories (queue.allowedRepos: only these may be scanned)");
  const prev = splitPatterns(rawList(raw, "queue", "allowedRepos"));
  const github = await p.list({ key: "repos.github", question: "GitHub organisations", default: prev.github, validate: ghOrg });
  const azure = await p.list({ key: "repos.azdo", question: "Azure DevOps organisations, or organisation/project", default: prev.azure, validate: azdo });
  const extra = await p.list({ key: "repos.extra", question: "Other allowed repo URL patterns (* = one path segment, trailing ** = any depth)", default: prev.extra, validate: pattern });
  const allowedRepos = repoPatterns(github, azure, extra);
  if (allowedRepos.length === 0) p.say("  warning: no repositories allowed — the worker will refuse every scan until queue.allowedRepos is set");
  const ghToken = github.length > 0 || cur.SCANX_GITHUB_TOKEN
    ? await p.secret({ key: "repos.githubToken", question: "GitHub token (fine-grained, Contents: read-only)", envVar: "SCANX_GITHUB_TOKEN", current: cur.SCANX_GITHUB_TOKEN })
    : "";
  const azToken = azure.length > 0 || cur.SCANX_AZDO_TOKEN
    ? await p.secret({ key: "repos.azdoToken", question: "Azure DevOps personal access token (Code: Read)", envVar: "SCANX_AZDO_TOKEN", current: cur.SCANX_AZDO_TOKEN })
    : "";
  const cleared: string[] = [];
  if (!ghToken && cur.SCANX_GITHUB_TOKEN) cleared.push("SCANX_GITHUB_TOKEN");
  if (!azToken && cur.SCANX_AZDO_TOKEN) cleared.push("SCANX_AZDO_TOKEN");
  const testUrl = await p.text({ key: "repos.testUrl", question: "A repository URL to test read access with (Enter to skip)", optional: true, validate: repoUrl });
  if (testUrl) {
    if (!repoAllowed(testUrl, allowedRepos)) p.say("  note: this URL is not in the allowlist above, so the worker would refuse to scan it");
    // The per-owner tokens already in the env file (added by hand) apply as the worker would use them.
    const r = await checkGit(testUrl, { ...gitCheckEnv(d.env, cur), SCANX_GITHUB_TOKEN: ghToken || undefined, SCANX_AZDO_TOKEN: azToken || undefined }, {
      timeoutMs: GIT_CHECK_TIMEOUT_MS, ...(d.gitRemoteOverride ? { remoteOverride: d.gitRemoteOverride } : {}),
    });
    await afterCheck(p, r, "repos");
  }

  // 4. Email.
  say(p, "", "4/5 Email (scan reports and the weekly digest)");
  let smtp: Plan["smtp"] = null;
  if (await p.confirm({ key: "smtp.enabled", question: "Send report emails?", default: true })) {
    const smtpHost = await p.text({ key: "smtp.host", question: "SMTP host", default: cur.SCANX_SMTP_HOST, validate: host });
    p.say("  (port 587 is often blocked by cloud providers; relays usually also listen on 2525)");
    const smtpPort = await p.text({ key: "smtp.port", question: "SMTP port", default: cur.SCANX_SMTP_PORT ?? String(DEFAULT_SMTP_PORT), validate: port });
    const tls = await p.choice({ key: "smtp.tls", question: "TLS (require = STARTTLS before login)", options: ["require", "off"] as const,
      default: cur.SCANX_SMTP_TLS === "off" ? "off" : "require" });
    const user = await p.text({ key: "smtp.user", question: "SMTP user (Enter for none)", default: cur.SCANX_SMTP_USER, optional: true });
    const password = user
      ? await p.secret({ key: "smtp.password", question: "SMTP password", envVar: "SCANX_SMTP_PASSWORD", current: cur.SCANX_SMTP_PASSWORD, required: true })
      : "";
    const from = await p.text({ key: "smtp.from", question: "From address", default: cur.SCANX_SMTP_FROM, validate: email });
    const allowedDomains = await p.list({ key: "email.allowedDomains", question: "Email domains reports may go to (queue.allowedEmailDomains)",
      default: rawList(raw, "queue", "allowedEmailDomains"), validate: domain });
    const mode = await p.choice({ key: "email.mode", question: "Mail a scan's report", options: ["new-only", "always"] as const,
      default: rawStr(raw, "email", "mode") === "always" ? "always" : DEFAULT_EMAIL.mode });
    const digest = await p.choice({ key: "email.digest", question: "Weekly digest of open findings", options: ["weekly", "off"] as const,
      default: rawStr(raw, "email", "digest") === "off" ? "off" : DEFAULT_EMAIL.digest });
    const env: Record<string, string> = {
      SCANX_SMTP_HOST: smtpHost, SCANX_SMTP_PORT: smtpPort, SCANX_SMTP_TLS: tls, SCANX_SMTP_FROM: from,
      ...(user ? { SCANX_SMTP_USER: user, SCANX_SMTP_PASSWORD: password } : {}),
    };
    const r = await checkSmtp(env, DEFAULT_EMAIL.timeoutMs);
    await afterCheck(p, r, "smtp");
    if (r.status === "ok" && await p.confirm({ key: "smtp.sendTest", question: "Send a test email now?", default: false })) {
      const to = await p.text({ key: "smtp.testTo", question: "Send it to", validate: email });
      showCheck(p, await sendTestMail(env, to, DEFAULT_EMAIL.timeoutMs));
    }
    smtp = { env, allowedDomains, mode, digest };
    if (!user) cleared.push(...["SCANX_SMTP_USER", "SCANX_SMTP_PASSWORD"].filter((k) => cur[k] !== undefined));
  } else {
    cleared.push(...Object.keys(cur).filter((k) => k.startsWith("SCANX_SMTP_")));
  }

  // 5. Webhooks.
  say(p, "", "5/5 Push webhooks (optional: scan every push; needs a TLS reverse proxy in front)");
  let webhooks: Plan["webhooks"] = null;
  const hadPort = rawStr(raw, "queue", "listenPort");
  if (await p.confirm({ key: "webhooks.enabled", question: "Receive push webhooks from GitHub / Azure DevOps?", default: hadPort !== undefined })) {
    const whPort = Number(await p.text({ key: "webhooks.port", question: "Listen port", default: hadPort ?? String(DEFAULT_WEBHOOK_PORT), validate: port }));
    const listenHost = await p.text({ key: "webhooks.listenHost", question: "Listen address (the TLS proxy forwards to it)",
      default: rawStr(raw, "queue", "listenHost") ?? (platform === "docker" ? "0.0.0.0" : DEFAULT_QUEUE.listenHost), validate: host });
    const publicHost = await p.text({ key: "webhooks.publicHost", question: "Public host name of the TLS proxy (e.g. scanx.example.com)", validate: host });
    const have = !!(cur.SCANX_GITHUB_WEBHOOK_SECRET && cur.SCANX_AZDO_HOOK_USER && cur.SCANX_AZDO_HOOK_PASSWORD);
    const generated = !have || await p.confirm({ key: "webhooks.regenerate", question: "Webhook secrets exist: generate new ones (GitHub / Azure DevOps must then be updated)?", default: false });
    const secrets: Record<string, string> = generated ? {
      SCANX_GITHUB_WEBHOOK_SECRET: randomBytes(WEBHOOK_SECRET_BYTES).toString("base64url"),
      SCANX_AZDO_HOOK_USER: `scanx-${randomBytes(HOOK_USER_BYTES).toString("base64url")}`,
      SCANX_AZDO_HOOK_PASSWORD: randomBytes(WEBHOOK_SECRET_BYTES).toString("base64url"),
    } : {};
    webhooks = { port: whPort, listenHost, publicHost, secrets, generated };
  }

  return {
    platform, installDir, workDir, serviceName: name, account: acct, envFile, existingYaml, existingEnvText,
    db: { host: dbHost, port: dbPort, database, schema, user: dbUser, password: dbPassword, ...(roles ? { roles } : {}) },
    allowedRepos, testUrl, tokens: { github: ghToken, azure: azToken }, smtp, webhooks, cleared,
  };
}

/**
 * The environment `--check --repo` tests git with: the caller's, minus any git
 * token of its own, plus every git token of the worker's env file (shared and
 * per owner, SCANX_GITHUB_TOKEN_<OWNER>), so it picks the token as the worker would.
 */
export function gitCheckEnv(base: Record<string, string | undefined>, file: Record<string, string>): Record<string, string | undefined> {
  const isToken = (k: string) => /^SCANX_(GITHUB|AZDO)_TOKEN(_|$)/.test(k);
  return {
    ...Object.fromEntries(Object.entries(base).filter(([k]) => !isToken(k))),
    ...Object.fromEntries(Object.entries(file).filter(([k]) => isToken(k))),
  };
}

/** The owner login works, may create roles, and which of our roles exist already. */
async function ownerCheck(ownerUrl: string, names: RoleNames, timeoutMs: number): Promise<{ result: CheckResult; existing: Set<string> }> {
  const { default: pg } = await import("pg");
  const c = new pg.Client({ ...pgConfig({ connectionString: ownerUrl }), connectionTimeoutMillis: timeoutMs });
  c.on("error", () => {});
  try {
    await c.connect();
    const me = await c.query("SELECT current_user AS u, rolsuper OR rolcreaterole AS can FROM pg_roles WHERE rolname = current_user");
    if (!me.rows[0]?.can) return { result: { name: "owner login", status: "failed", detail: `${me.rows[0]?.u} may not create roles` }, existing: new Set() };
    const have = await c.query("SELECT rolname FROM pg_roles WHERE rolname = ANY($1)", [ROLE_KEYS.map((k) => names[k])]);
    const existing = new Set<string>(have.rows.map((r: { rolname: string }) => r.rolname));
    return { result: { name: "owner login", status: "ok", detail: `${me.rows[0].u} may create roles${existing.size ? `; existing: ${[...existing].join(", ")}` : ""}` }, existing };
  } catch (err) {
    return { result: { name: "owner login", status: "failed", detail: maskUrl((err as Error)?.message ?? String(err)) }, existing: new Set() };
  } finally {
    await c.end().catch(() => {});
  }
}

function summary(p: Prompter, s: Plan): void {
  const set = (v: string | undefined) => (v ? "(set)" : "(not set)");
  const lines = [
    "", "Summary (secrets are not shown)",
    `  platform            ${s.platform}, service ${s.serviceName}${s.account ? `, account ${s.account}` : ""}`,
    `  worker directory    ${s.installDir} (scanx.yaml; queue.workDir ${s.workDir})`,
    `  secrets file        ${s.envFile}`,
    `  database            ${s.db.host}:${s.db.port}/${s.db.database}, schema ${s.db.schema}, worker login ${s.db.user}`,
    ...(s.db.roles ? [`  database roles      create/update ${ROLE_KEYS.map((k) => s.db.roles!.names[k]).join(", ")}; new passwords for ${
      Object.keys(s.db.roles.passwords).map((k) => s.db.roles!.names[k as RoleKey]).join(", ") || "none"}`] : []),
    `  allowed repos       ${s.allowedRepos.join(", ") || "(none)"}`,
    `  GitHub token        ${set(s.tokens.github)}`,
    `  Azure DevOps token  ${set(s.tokens.azure)}`,
    s.smtp
      ? `  email               ${s.smtp.env.SCANX_SMTP_HOST}:${s.smtp.env.SCANX_SMTP_PORT} (TLS ${s.smtp.env.SCANX_SMTP_TLS}) from ${s.smtp.env.SCANX_SMTP_FROM}, `
        + `password ${set(s.smtp.env.SCANX_SMTP_PASSWORD)}, mode ${s.smtp.mode}, digest ${s.smtp.digest}, domains ${s.smtp.allowedDomains.join(", ") || "(any committer)"}`
      : "  email               off",
    s.webhooks
      ? `  webhooks            ${s.webhooks.listenHost}:${s.webhooks.port} behind https://${s.webhooks.publicHost}; secrets ${s.webhooks.generated ? "(generated)" : "(kept)"}`
      : "  webhooks            off",
    "",
  ];
  say(p, ...lines);
}

async function apply(s: Plan, d: SetupDeps, done: string[]): Promise<number> {
  const p = d.prompter;
  const yamlPath = join(s.installDir, "scanx.yaml");
  const workPath = resolve(s.installDir, s.workDir);
  const patch: Record<string, unknown> = {
    "history.schema": s.db.schema,
    "queue.workDir": s.workDir,
    "queue.allowedRepos": s.allowedRepos,
    // Email off: no SMTP variables are left, and the digest (which needs them) is off too.
    ...(s.smtp ? { "queue.allowedEmailDomains": s.smtp.allowedDomains, "email.mode": s.smtp.mode, "email.digest": s.smtp.digest } : { "email.digest": "off" }),
    "queue.listenPort": s.webhooks?.port,
    ...(s.webhooks ? { "queue.listenHost": s.webhooks.listenHost } : {}),
  };
  const yamlText = mergeScanxYaml(s.existingYaml, patch);
  // The merged file must load before anything is written.
  const scratch = mkdtempSync(join(tmpdir(), "scanx-setup-"));
  try {
    writeFileSync(join(scratch, "scanx.yaml"), yamlText);
    loadConfigFile(join(scratch, "scanx.yaml"));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  const dbUrl = workerDbUrl({ host: s.db.host, port: s.db.port, database: s.db.database, user: s.db.user, password: s.db.password });
  const envText = serializeEnv(s.existingEnvText, {
    ...Object.fromEntries(s.cleared.map((k) => [k, null])),
    SCANX_DB_URL: dbUrl,
    ...(s.tokens.github ? { SCANX_GITHUB_TOKEN: s.tokens.github } : {}),
    ...(s.tokens.azure ? { SCANX_AZDO_TOKEN: s.tokens.azure } : {}),
    ...(s.smtp?.env ?? {}),
    ...(s.webhooks?.secrets ?? {}),
  });
  const envOpts = { platform: d.hostPlatform, isRoot: d.isRoot, exec: d.exec, ...(s.account && s.platform !== "docker" ? { account: s.account } : {}) };

  // Pre-flight, before the database is touched: the directories can be made and handed to the
  // service account, and a private file can be written where the secrets go (account resolves,
  // ACL / chown work). A problem here leaves the database and every setting file unchanged.
  mkdirSync(s.installDir, { recursive: true });
  mkdirSync(workPath, { recursive: true, mode: 0o700 });
  await ownDirs(s, d, workPath);
  const probe = join(dirname(s.envFile), `.scanx-setup-probe-${process.pid}-${randomBytes(4).toString("hex")}`);
  try {
    await writeEnvFile(probe, "", envOpts);
  } finally {
    rmSync(probe, { force: true });
  }

  if (s.db.roles) {
    p.say("Setting up the database (migrate, roles, grants) ...");
    const r = await setupRoles({ ownerUrl: s.db.roles.ownerUrl, schema: s.db.schema, names: s.db.roles.names, passwords: s.db.roles.passwords,
      connectTimeoutMs: DEFAULT_HISTORY.connectTimeoutMs });
    done.push(`database roles and grants (schema ${s.db.schema})`);
    p.say(`  schema ${s.db.schema} at v${r.schemaVersion}; created ${r.created.join(", ") || "no new roles"}; grants applied`);
    showCheck(p, await checkDb(dbUrl, s.db.schema, DEFAULT_HISTORY.connectTimeoutMs));
  }

  try {
    writeFileAtomic(yamlPath, yamlText);
    done.push(yamlPath);
    p.say(`wrote ${yamlPath}`);
    await writeEnvFile(s.envFile, envText, envOpts);
    done.push(s.envFile);
    p.say(`wrote ${s.envFile} (${d.hostPlatform === "win32" ? "ACL: service account, Administrators, SYSTEM" : "mode 0600"})`);
  } catch (err) {
    // The database already has the new passwords: they must not be lost with the unwritten file.
    shownOnce(p, s, !done.includes(s.envFile));
    throw err;
  }

  shownOnce(p, s, false);

  // Service and checks.
  let serviceOk = true;
  if (await p.confirm({ key: "service.install", question: `Install ${s.platform === "docker" ? "the Docker files" : `and start the ${s.serviceName} service`} now?`,
    default: s.platform === "docker" || (s.platform === "systemd" ? d.hostPlatform === "linux" && d.isRoot : d.hostPlatform === "win32") })) {
    serviceOk = await installService(s, d);
  }
  if (!(await p.confirm({ key: "checks.run", question: "Run the checks now?", default: true }))) return serviceOk ? 0 : 1;
  const results = await allChecks({
    platform: s.platform, installDir: s.installDir, envFile: s.envFile, name: s.serviceName,
    ...(p.preset("service.out") ? { out: p.preset("service.out")! } : {}), ...(s.testUrl ? { repo: s.testUrl } : {}),
  }, d);
  p.say(formatChecks(results));
  return serviceOk && results.every((r) => r.status !== "failed") ? 0 : 1;
}

/** As root on Linux: the worker directory and queue.workDir belong to the service account. */
async function ownDirs(s: Plan, d: SetupDeps, workPath: string): Promise<void> {
  if (s.platform === "systemd" && d.isRoot && d.hostPlatform !== "win32" && s.account) {
    const id = async (flag: string) => {
      const v = (await d.exec("id", [flag, s.account])).stdout.trim();
      if (!/^\d+$/.test(v)) throw new Error(`cannot resolve the service account '${s.account}'`);
      return Number(v);
    };
    const uid = await id("-u");
    const gid = await id("-g");
    for (const dir of [s.installDir, workPath]) chownSync(dir, uid, gid);
  } else if (s.platform === "windows" && d.hostPlatform === "win32" && s.account) {
    await d.exec("icacls", [s.installDir, "/grant", `${s.account}:(OI)(CI)M`]);
  }
}

/** The generated secrets someone must copy elsewhere (CI, a dashboard, GitHub / Azure DevOps): printed here, once. */
function shownOnce(p: Prompter, s: Plan, includeWorker: boolean): void {
  const pw = s.db.roles?.passwords ?? {};
  const others = ROLE_KEYS.filter((k) => (includeWorker || k !== "worker") && pw[k]);
  const hooks = s.webhooks?.generated ? s.webhooks.secrets : {};
  if (others.length === 0 && Object.keys(hooks).length === 0 && !s.webhooks) return;
  const lines = ["", "================ store these now — they are not shown again ================"];
  if (others.length > 0) {
    lines.push(includeWorker
      ? "Database logins (ALREADY SET in the database; the secrets file was NOT written — put the worker's into SCANX_DB_URL):"
      : "Database logins (the worker's is already in the secrets file):");
    for (const k of others) {
      const use = { worker: "the worker's SCANX_DB_URL", ci: "CI secret SCANX_DB_URL", submit: "people who queue scans", triage: "triage / a dashboard's role" }[k];
      lines.push(`  ${s.db.roles!.names[k].padEnd(16)} ${pw[k]}   (${use})`);
    }
    lines.push(`  URL form: postgres://<role>:<password>@${s.db.host}:${s.db.port}/${s.db.database}`);
  }
  if (s.webhooks) {
    lines.push("Webhooks:");
    lines.push(`  GitHub payload URL        https://${s.webhooks.publicHost}/hooks/github  (content type application/json, push events)`);
    lines.push(`  Azure DevOps service hook https://${s.webhooks.publicHost}/hooks/azdo  (Code pushed, basic authentication)`);
    if (hooks.SCANX_GITHUB_WEBHOOK_SECRET) {
      lines.push(`  GitHub webhook secret     ${hooks.SCANX_GITHUB_WEBHOOK_SECRET}`);
      lines.push(`  Azure DevOps user         ${hooks.SCANX_AZDO_HOOK_USER}`);
      lines.push(`  Azure DevOps password     ${hooks.SCANX_AZDO_HOOK_PASSWORD}`);
    } else {
      lines.push("  (the existing webhook secrets were kept; they are in the secrets file)");
    }
  }
  lines.push("===========================================================================", "");
  say(p, ...lines);
}

async function installService(s: Plan, d: SetupDeps): Promise<boolean> {
  const p = d.prompter;
  const winsw = s.platform === "windows"
    ? await p.text({ key: "service.winsw", question: "Path to the WinSW executable (download it from its GitHub releases)", validate: (v) => (existsSync(v) ? null : "file not found") })
    : undefined;
  const out = p.preset("service.out");
  const deps = { hostPlatform: d.hostPlatform, ...d.service, exec: d.exec };
  const args = {
    platform: s.platform, name: s.serviceName, workdir: s.installDir, dryRun: false,
    ...(s.platform === "docker" ? { out: out ?? s.installDir } : out ? { out } : {}),
    ...(s.platform !== "docker" ? { envFile: s.envFile } : {}),
    ...(s.account ? { user: s.account } : {}), ...(winsw ? { winsw } : {}),
    // The wizard wrote .env and points it at an existing database.
    ...(s.platform === "docker" ? { externalDb: true, envWritten: true } : {}),
  };
  const r = await runService("install", args, deps);
  p.say(r.output);
  if (r.exitCode !== 0) return false;
  if (s.platform === "windows") {
    const st = await runService("start", args, deps);
    p.say(st.output);
    return st.exitCode === 0;
  }
  return true;
}

export interface CheckTarget {
  platform: ServicePlatform;
  installDir: string;
  envFile: string;
  name: string;
  /** Where the service files are, when not the platform default. */
  out?: string;
  /** A repository URL for the git check (skipped without one). */
  repo?: string;
}

async function allChecks(t: CheckTarget, d: SetupDeps): Promise<CheckResult[]> {
  const results: CheckResult[] = [checkConfig(t.installDir), checkEnvFile(t.envFile, d.hostPlatform)];
  let file: Record<string, string> = {};
  try {
    file = existsSync(t.envFile) ? loadEnvFile(t.envFile) : {};
  } catch (err) {
    results.push({ name: "env file", status: "failed", detail: (err as Error).message });
  }
  let cfg: ReturnType<typeof loadConfig> | null = null;
  try {
    cfg = loadConfig(t.installDir);
  } catch { /* reported by checkConfig */ }
  const schema = cfg?.history.schema ?? DEFAULT_HISTORY.schema;
  results.push(file.SCANX_DB_URL
    ? await checkDb(file.SCANX_DB_URL, schema, cfg?.history.connectTimeoutMs ?? DEFAULT_HISTORY.connectTimeoutMs)
    : { name: "database", status: "failed", detail: "SCANX_DB_URL is not set in the secrets file" });
  results.push(t.repo
    ? await checkGit(t.repo, gitCheckEnv(d.env, file), {
      timeoutMs: GIT_CHECK_TIMEOUT_MS, ...(d.gitRemoteOverride ? { remoteOverride: d.gitRemoteOverride } : {}),
    })
    : { name: "git", status: "skipped", detail: "give --repo <url> to test read access" });
  results.push(file.SCANX_SMTP_HOST
    ? await checkSmtp(file, cfg?.email.timeoutMs ?? DEFAULT_EMAIL.timeoutMs)
    : { name: "smtp", status: "skipped", detail: "SCANX_SMTP_HOST is not set (email off)" });
  results.push(await checkService({ platform: t.platform, name: t.name, workdir: t.installDir, ...(t.out ? { out: t.out } : {}) }, d.exec));
  results.push(cfg?.queue.listenPort !== undefined
    ? await checkWebhook(cfg.queue.listenHost, cfg.queue.listenPort, GIT_CHECK_TIMEOUT_MS / 6)
    : { name: "webhook", status: "skipped", detail: "queue.listenPort is not set (webhooks off)" });
  return results;
}

/** `scanx setup --check`: the checks only, against the existing files. 0 when none failed, else 1. */
export async function runSetupCheck(o: Partial<CheckTarget>, d: SetupDeps): Promise<number> {
  const platform = o.platform ?? (d.hostPlatform === "win32" ? "windows" : "systemd");
  const defs = platformDefaults(platform, d.cwd);
  const t: CheckTarget = {
    platform, installDir: resolve(o.installDir ?? defs.installDir), envFile: resolve(o.envFile ?? defs.envFile), name: o.name ?? "scanx-worker",
    ...(o.out ? { out: o.out } : {}), ...(o.repo ? { repo: o.repo } : {}),
  };
  d.prompter.say(`scanx setup --check (${t.platform}; ${join(t.installDir, "scanx.yaml")}; ${t.envFile})`);
  const results = await allChecks(t, d);
  d.prompter.say(formatChecks(results));
  const bad = results.filter((r) => r.status === "failed").length;
  d.prompter.say(bad ? `${bad} check(s) failed` : "all checks passed");
  d.prompter.close();
  return bad ? 1 : 0;
}

