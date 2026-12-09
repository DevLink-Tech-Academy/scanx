import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";
import { isSeverity, SEVERITY_ORDER, type AnalyzerName, type Severity } from "./finding.js";

export interface RuleOverride { enabled?: boolean; severity?: Severity }

/** Dependency scanning (Plan 11): offline OSV advisory matching over lockfiles. */
export interface ScaConfig {
  /** Add the sca analyzer to the default analyzer list (an explicit `analyzers` / `--analyzers` list decides on its own). */
  enabled: boolean;
  /** Where `scanx sca update` writes, and scans read, the advisory database (`~` = the home directory). */
  dbPath: string;
  /** Base URL of the OSV bucket `scanx sca update` downloads `<Ecosystem>/all.zip` from. */
  feedUrl: string;
}

export const DEFAULT_SCA: Readonly<ScaConfig> = Object.freeze({
  enabled: false,
  dbPath: "~/.cache/scanx/osv",
  feedUrl: "https://osv-vulnerabilities.storage.googleapis.com",
});

export interface SastConfig {
  /** Warn (never abort) when the sast analyzer's cross-file linking pass takes
   * longer than this, in milliseconds — see this file's own
   * `DEFAULT_LINK_BUDGET_MS` (the single source of truth; `@scanx-sec/sast` re-exports it). */
  linkBudgetMs: number;
  /** Most FLOW-BEARING same-name candidates the cross-file linker will fan out
   * to when import/same-file narrowing leaves more than one candidate (interface
   * dispatch: one interface-typed call, N implementations). Flow-less candidates
   * (bodyless declarations) do not count against it and are linked without
   * limit; the full set size is reported in `metadata.dispatch.candidates`.
   * 0 disables fan-out entirely — see `DEFAULT_LINK_FANOUT_MAX`. */
  linkFanoutMax: number;
  /** Most same-name candidates IN TOTAL (flow-less ones included) a tier-2
   * fan-out may span; a wider ambiguity is skipped. Bounds the name-only guess
   * on common method names (`get`, `run`, `send`) that `linkFanoutMax` alone
   * does not, because flow-less candidates never count against that cap.
   * 0 means no raw bound — see `DEFAULT_LINK_RAW_WIDTH_MAX`. */
  linkRawWidthMax: number;
  /** Skip test code in the sast analyzer: files under a directory named in
   * `DEFAULT_SAST_TEST_DIRS`, and files matching their language executor's
   * test-file naming convention. SAST-only — the secrets analyzer still scans
   * test files, because a real credential committed in a test is still leaked. */
  skipTests: boolean;
  /** Directory names that mark test code for `skipTests` (a path SEGMENT equal
   * to one of them). Defaults to `DEFAULT_SAST_TEST_DIRS`; a user list REPLACES
   * it. File-name conventions (`*_test.go`, `*.spec.ts`) are per-language and
   * apply regardless. */
  testDirs: string[];
  /** Razor / Web Forms views (controller -> view linking). */
  views: SastViewsConfig;
  /**
   * FP tuning R4: a regular expression (JavaScript syntax) of the call names that
   * READ STORED DATA — a database / repository lookup whose result a rule with
   * `taint.lookups` treats as clean (java.sql-injection) or as a second-order source
   * (java.sql-injection-stored). Unset: each language executor's own list (java:
   * `query`, `queryFor*`, `find*`, `get*ById`). A string REPLACES it for every language; a
   * mapping (`java: '...'`) for the languages it names. The expression is anchored: it
   * must match the whole call name.
   */
  lookupCalls?: string | Record<string, string>;
  /**
   * FP tuning R5 / G1: guard METHOD names per rule category (the rule id after its
   * language prefix: `ssrf`, `sql-injection`). A call in statement position to one of
   * them clears its tainted arguments for the rest of the block, for every rule of
   * that category — the fallback when a guard is not summarized as one (its checks
   * live in a library, say). Default: none (guards are derived from call summaries).
   */
  taintGuards: Record<string, string[]>;
  /**
   * FP tuning R4a: fixed-point rounds of the per-file call summaries (a helper that
   * delegates to a helper that delegates ... needs one round per hop the order of the
   * file does not settle). Each round is sound; fewer rounds only cost precision.
   * See `DEFAULT_SUMMARY_ROUNDS`.
   */
  summaryRounds: number;
}

/** The secrets analyzer (FP tuning S2 / S4). */
export interface SecretsConfig {
  /**
   * Severity a secret found in TEST code is reported at (when lower than the
   * finding's own): files under a `sast.testDirs` directory or a `fixtures`
   * directory, and test file names (`*.test.ts`, `FooTest.java`, `FooIT.java`).
   * Such findings are never dropped — a real credential committed in a test is
   * still leaked — and carry `metadata.testCode: true`.
   */
  testSeverity: Severity;
  /**
   * Regular expressions (JavaScript syntax) for credential-named VALUES that are
   * names, not secrets: an entropy hit whose whole value matches one is skipped.
   * Defaults to `DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS`; a user list REPLACES it.
   */
  valueAllowPatterns: string[];
}

/**
 * The single source of truth for `secrets.valueAllowPatterns`: URL / route paths of
 * two or more short segments (`/api/v1/auth/{id}/token`; not a `/`-led base64 secret), dotted identifiers (`iam.account.password_changed`),
 * UPPER_SNAKE names with two or more underscores (`APP_DB_PASSWORD_ENV`), and file
 * paths with an extension (`config/keys/service.json`).
 */
export const DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS: readonly string[] = Object.freeze([
  "^(/[\\w.{}-]{1,24}){2,}/?$",
  "^[a-z0-9_]+(\\.[a-z0-9_-]+)+$",
  "^[A-Z][A-Z0-9]*(_[A-Z0-9]+){2,}$",
  "^(\\.{0,2}/)?([\\w.-]+/)+[\\w.-]+\\.[A-Za-z][A-Za-z0-9]{0,7}$",
]);

export const DEFAULT_SECRETS: Readonly<{ testSeverity: Severity }> = Object.freeze({ testSeverity: "low" as Severity });

export interface SastViewsConfig {
  /** A view no controller / page model render resolves to keeps its model (`Model`) as a
   * taint source (true, the default: recall), or treats it as clean (false). */
  modelSourceWhenUnlinked: boolean;
}

/**
 * Structurally identical to `@scanx-sec/ai`'s `AiSettings` — deliberately NOT
 * imported from there. Dependency direction is ai -> core, so core defines
 * its own local shape and TypeScript's structural typing bridges the two at
 * the cli layer (the only place that depends on both packages).
 */
export interface AiConfig {
  enabled: boolean;
  provider: "claude" | "openai-compatible";
  model?: string;
  baseUrl?: string;
  batchSize: number;
  timeoutMs: number;
  /** 0..1 — findings with ai.confidence below this are demoted to "info". Unset = no demotion. */
  demoteBelowConfidence?: number;
}

/**
 * Scan history (recorded in PostgreSQL by `@scanx-sec/history`). On by default:
 * with no `dbUrl` (and no `SCANX_DB_URL`) the recorder connects to
 * `host`/`port`/`database`, taking the user and password from PostgreSQL's own
 * `PGUSER` / `PGPASSWORD` / pgpass — never from here.
 */
export interface HistoryConfig {
  /** `false` switches scan history off (as does `SCANX_HISTORY=off`). Unset or `true`: on. */
  enabled?: boolean;
  /** Explicit connection URL; `SCANX_DB_URL` overrides it. */
  dbUrl?: string;
  /** Directory of the built-in database, used when no server is configured (`SCANX_HISTORY_PATH` overrides it; default `~/.scanx/history`). */
  path?: string;
  /** Set only when scanx.yaml sets them; otherwise `PGHOST` / `PGPORT` / `PGDATABASE`, else DEFAULT_HISTORY's. */
  host?: string;
  port?: number;
  database?: string;
  project?: string;
  repoId?: string;
  mainBranch?: string;
  schema: string;
  connectTimeoutMs: number;
}

/** The single source of truth for the history defaults (frozen; copied per config). */
export const DEFAULT_HISTORY = Object.freeze({
  host: "localhost", port: 5432, database: "postgres", schema: "scanx", connectTimeoutMs: 5000,
});
const HISTORY_SCHEMA_NAME = /^[a-z_][a-z0-9_]*$/;

/**
 * Emailing the report (`--email`). SMTP settings come from the environment
 * only (SCANX_SMTP_HOST / _PORT / _USER / _PASSWORD / _FROM), never from here.
 */
export interface EmailConfig {
  /** Recipient patterns never mailed when the address comes from git (`*` = any text, case-insensitive). */
  skipRecipients: string[];
  /** SMTP connect / greeting / socket timeout. */
  timeoutMs: number;
  /**
   * `new-only`: a scan's report is mailed only when it has a finding the previous
   * recorded scan of the same branch did not have; `always`: every scan.
   */
  mode: EmailMode;
  /** The weekly per-person digest of open findings, sent by the worker (`off` disables it). */
  digest: "weekly" | "off";
  /** The digest's day of the week (UTC). */
  digestDay: DigestDay;
  /** The digest's hour of the day, 0-23 UTC. */
  digestHourUtc: number;
  /**
   * A worker that (re)starts after an unsent slot still sends that period's
   * digest within this many hours of the slot; later, the period is skipped
   * (so upgrading a worker mid-week does not mail everyone at once). 0-168.
   */
  digestCatchUpHours: number;
}

export type EmailMode = "new-only" | "always";
export type DigestDay = "sun" | "mon" | "tue" | "wed" | "thu" | "fri" | "sat";
/** In `Date.getUTCDay()` order: index 0 is Sunday. */
export const DIGEST_DAYS: readonly DigestDay[] = Object.freeze(["sun", "mon", "tue", "wed", "thu", "fri", "sat"] as DigestDay[]);
export const EMAIL_MODES: readonly EmailMode[] = Object.freeze(["new-only", "always"] as EmailMode[]);

export const DEFAULT_EMAIL_TIMEOUT_MS = 30000;

/** Email defaults besides the recipient skip list (frozen; copied per config). */
export const DEFAULT_EMAIL = Object.freeze({
  timeoutMs: DEFAULT_EMAIL_TIMEOUT_MS, mode: "new-only" as EmailMode, digest: "weekly" as "weekly" | "off",
  digestDay: "mon" as DigestDay, digestHourUtc: 7, digestCatchUpHours: 24,
});

/** Triage decisions (false positive / accepted risk) recorded in scan history. */
export interface TriageConfig {
  /** The longest an accepted risk may be accepted for, in days from the decision. */
  maxAcceptDays: number;
}

export const DEFAULT_TRIAGE: Readonly<TriageConfig> = Object.freeze({ maxAcceptDays: 90 });

/** No-reply addresses (e.g. bot co-author or GitHub web-flow addresses) are never mailed. */
export const DEFAULT_EMAIL_SKIP: readonly string[] = Object.freeze(["noreply@*", "no-reply@*", "*@users.noreply.github.com"]);

/**
 * The scan queue and its worker (`scanx queue`, `scanx worker`). Tunables only:
 * git tokens, webhook secrets and the database URL come from the environment
 * (or the worker's `--env-file`), never from here.
 */
export interface QueueConfig {
  /** Where the worker keeps repo mirrors and per-job checkouts. */
  workDir: string;
  /** Most jobs one worker runs at once. */
  concurrency: number;
  /** Fallback poll interval when no NOTIFY arrives. */
  pollMs: number;
  /** How often a running job's heartbeat (and the stale sweeper) runs. */
  heartbeatMs: number;
  /** A running request whose heartbeat is older than this is requeued (its worker died). */
  staleAfterMs: number;
  /** Attempts before a request is failed for good. */
  maxAttempts: number;
  /** A job running longer than this is stopped and failed. */
  jobTimeoutMs: number;
  /** On stop, how long running jobs may finish before they are requeued (0 = requeue at once). */
  graceMs: number;
  /** Repo URL patterns that may be scanned (`*` = one path segment); empty = nothing allowed. */
  allowedRepos: string[];
  /** Repo URL patterns never scanned, even when allowedRepos matches them (e.g. the scanner's own repo). */
  deniedRepos: string[];
  /** Address the webhook listener binds to. */
  listenHost: string;
  /** Port of the webhook listener (`scanx worker --listen` overrides it); unset = no listener. */
  listenPort?: number;
  /** Webhook request bodies larger than this are rejected. */
  maxBodyBytes: number;
  /** Most simultaneous webhook connections; more are refused. */
  maxConnections: number;
  /** After SIGTERM, how long a killed scan process gets before SIGKILL. */
  killGraceMs: number;
  /** Extra environment variable names handed to the scan process (it gets an allowlist only). */
  passEnv: string[];
  /** Most of a finished job's warnings the worker logs (the rest are counted; all are in the report). */
  logWarningsMax: number;
  /**
   * Email domains queued scans may mail. Empty: committers are mailed as usual and
   * `--email-to` overrides are refused. Non-empty: an override must be in it, and a
   * committer outside it is not mailed.
   */
  allowedEmailDomains: string[];
}

export const DEFAULT_QUEUE: Readonly<Omit<QueueConfig, "allowedRepos" | "deniedRepos" | "passEnv" | "allowedEmailDomains"> & {
  allowedRepos: readonly string[]; deniedRepos: readonly string[]; passEnv: readonly string[]; allowedEmailDomains: readonly string[];
}> = Object.freeze({
  workDir: ".scanx-work",
  concurrency: 2,
  pollMs: 5000,
  heartbeatMs: 10000,
  staleAfterMs: 60000,
  maxAttempts: 3,
  jobTimeoutMs: 3600000,
  graceMs: 300000,
  allowedRepos: Object.freeze([] as string[]),
  deniedRepos: Object.freeze([] as string[]),
  listenHost: "127.0.0.1",
  maxBodyBytes: 1048576,
  maxConnections: 64,
  killGraceMs: 5000,
  passEnv: Object.freeze([] as string[]),
  logWarningsMax: 20,
  allowedEmailDomains: Object.freeze([] as string[]),
});

/** Validates the user's `queue:` block (every error names its key) and merges it over the defaults. */
function queueConfig(raw: unknown): QueueConfig {
  const q = (raw ?? {}) as Record<string, unknown>;
  const fail = (k: string, expected: string): never => {
    throw new Error(`Invalid queue.${k} value '${JSON.stringify(q[k])}' in scanx.yaml: expected ${expected}`);
  };
  const posInt = (k: "concurrency" | "pollMs" | "heartbeatMs" | "staleAfterMs" | "maxAttempts" | "jobTimeoutMs" | "maxBodyBytes" | "killGraceMs" | "maxConnections") => {
    const v = q[k];
    if (v !== undefined && !(typeof v === "number" && Number.isInteger(v) && v > 0)) fail(k, "a positive integer");
    return (v as number | undefined) ?? DEFAULT_QUEUE[k];
  };
  const str = (k: "workDir" | "listenHost") => {
    const v = q[k];
    if (v !== undefined && !(typeof v === "string" && v.trim() !== "")) fail(k, "a non-empty string");
    return (v as string | undefined) ?? DEFAULT_QUEUE[k];
  };
  const grace = q.graceMs;
  if (grace !== undefined && !(typeof grace === "number" && Number.isInteger(grace) && grace >= 0)) {
    fail("graceMs", "a non-negative integer number of milliseconds");
  }
  const logMax = q.logWarningsMax;
  if (logMax !== undefined && !(typeof logMax === "number" && Number.isInteger(logMax) && logMax >= 0)) {
    fail("logWarningsMax", "a non-negative integer");
  }
  const patterns = (k: "allowedRepos" | "deniedRepos"): string[] => {
    const v = q[k];
    if (v !== undefined && !(Array.isArray(v) && v.every((r) => typeof r === "string" && r.trim() !== ""))) {
      fail(k, "a list of repo URL patterns (e.g. ['https://github.com/org/*'])");
    }
    return [...((v as string[] | undefined) ?? DEFAULT_QUEUE[k])];
  };
  const pass = q.passEnv;
  if (pass !== undefined && !(Array.isArray(pass) && pass.every((r) => typeof r === "string" && /^[A-Za-z_][A-Za-z0-9_]*$/.test(r)))) {
    fail("passEnv", "a list of environment variable names");
  }
  const domains = q.allowedEmailDomains;
  if (domains !== undefined && !(Array.isArray(domains)
    && domains.every((d) => typeof d === "string" && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(d)))) {
    fail("allowedEmailDomains", "a list of email domains (e.g. [yourorg.com])");
  }
  const port = q.listenPort;
  if (port !== undefined && !(typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535)) {
    fail("listenPort", "a port number (1-65535)");
  }
  return {
    workDir: str("workDir"),
    concurrency: posInt("concurrency"),
    pollMs: posInt("pollMs"),
    heartbeatMs: posInt("heartbeatMs"),
    staleAfterMs: posInt("staleAfterMs"),
    maxAttempts: posInt("maxAttempts"),
    jobTimeoutMs: posInt("jobTimeoutMs"),
    graceMs: (grace as number | undefined) ?? DEFAULT_QUEUE.graceMs,
    allowedRepos: patterns("allowedRepos"),
    deniedRepos: patterns("deniedRepos"),
    listenHost: str("listenHost"),
    maxBodyBytes: posInt("maxBodyBytes"),
    maxConnections: posInt("maxConnections"),
    killGraceMs: posInt("killGraceMs"),
    passEnv: [...((pass as string[] | undefined) ?? DEFAULT_QUEUE.passEnv)],
    logWarningsMax: (logMax as number | undefined) ?? DEFAULT_QUEUE.logWarningsMax,
    allowedEmailDomains: ((domains as string[] | undefined) ?? DEFAULT_QUEUE.allowedEmailDomains).map((d) => d.toLowerCase()),
    ...(port !== undefined ? { listenPort: port as number } : {}),
  };
}

export interface ScanxConfig {
  analyzers: AnalyzerName[];
  failOn: Severity;
  exclude: string[];
  rules: Record<string, RuleOverride>;
  internalPackagePrefixes: string[];
  sast: SastConfig;
  secrets: SecretsConfig;
  sca: ScaConfig;
  ai: AiConfig;
  history: HistoryConfig;
  email: EmailConfig;
  queue: QueueConfig;
  triage: TriageConfig;
}

/** Frozen: it is exported and also feeds every config, so it must never be mutated. */
export const DEFAULT_EXCLUDES: readonly string[] = Object.freeze([
  "**/node_modules/**", "**/.git/**", "**/dist/**", "**/build/**",
  "**/out/**", "**/vendor/**", "**/.next/**", "**/coverage/**",
  "**/*.min.js", "**/*.map",
  // Build output of other toolchains. Kept to the generated sub-folders, so a
  // source directory that merely happens to be called `target` or `obj` is
  // still scanned.
  "**/target/classes/**", "**/target/test-classes/**", "**/target/generated-sources/**",
  "**/.gradle/**", "**/__pycache__/**", "**/.venv/**",
  "**/bin/Debug/**", "**/bin/Release/**", "**/obj/Debug/**", "**/obj/Release/**",
]);

const DEFAULT_ANALYZERS: readonly AnalyzerName[] = Object.freeze<AnalyzerName[]>([
  "secrets", "sast",
]);
const DEFAULT_FAIL_ON: Severity = "high";
/**
 * The single source of truth for the sast cross-file-linking budget default.
 * Exported (flows through `index.ts`'s `export * from "./config.js"`) so
 * `@scanx-sec/sast` — which already depends on `@scanx-sec/core` — imports this
 * instead of redeclaring the literal.
 */
export const DEFAULT_LINK_BUDGET_MS = 30_000;
/**
 * The single source of truth for the cross-file linker's dispatch fan-out cap.
 * Exported like {@link DEFAULT_LINK_BUDGET_MS} so `@scanx-sec/rules-engine` and
 * `@scanx-sec/sast` read the tunable from here instead of redeclaring the literal.
 * 3 covers the common "interface with a handful of implementations" shape while
 * keeping the false-positive surface of name-only fan-out small; 0 disables it.
 */
export const DEFAULT_LINK_FANOUT_MAX = 3;
/**
 * The single source of truth for the total-width bound on a dispatch fan-out
 * (flow-less candidates included). 12 admits an interface with its handful of
 * implementations plus some bodyless declarations, and rejects the long tail of
 * unrelated same-name helpers a large repo accumulates; 0 disables the bound.
 */
export const DEFAULT_LINK_RAW_WIDTH_MAX = 12;
/** The single source of truth for `sast.summaryRounds` (FP tuning R4a). */
export const DEFAULT_SUMMARY_ROUNDS = 4;
/**
 * Directory names that hold test code in every ecosystem this build scans (a
 * path segment equal to one of these marks the file as test code for
 * `sast.skipTests`). Language-specific test FILE naming lives in each language
 * executor (`LanguageSupport.testFilePattern`), not here.
 */
export const DEFAULT_SAST_TEST_DIRS: readonly string[] = Object.freeze([
  "test", "tests", "__tests__", "__mocks__", "spec", "testdata",
]);

const AI_PROVIDERS = ["claude", "openai-compatible"] as const;
type AiProvider = (typeof AI_PROVIDERS)[number];
function isAiProvider(v: unknown): v is AiProvider {
  return typeof v === "string" && (AI_PROVIDERS as readonly string[]).includes(v);
}

const DEFAULT_AI: Readonly<Pick<AiConfig, "enabled" | "provider" | "batchSize" | "timeoutMs">> = Object.freeze({
  enabled: false, provider: "claude", batchSize: 10, timeoutMs: 60_000,
});

/** Every call returns freshly allocated arrays/objects, never shared state. */
function defaults(): ScanxConfig {
  return {
    analyzers: [...DEFAULT_ANALYZERS],
    failOn: DEFAULT_FAIL_ON,
    exclude: [...DEFAULT_EXCLUDES],
    rules: {},
    internalPackagePrefixes: [],
    sast: {
      linkBudgetMs: DEFAULT_LINK_BUDGET_MS,
      linkFanoutMax: DEFAULT_LINK_FANOUT_MAX,
      linkRawWidthMax: DEFAULT_LINK_RAW_WIDTH_MAX,
      skipTests: true,
      testDirs: [...DEFAULT_SAST_TEST_DIRS],
      views: { modelSourceWhenUnlinked: true },
      taintGuards: {},
      summaryRounds: DEFAULT_SUMMARY_ROUNDS,
    },
    secrets: { testSeverity: DEFAULT_SECRETS.testSeverity, valueAllowPatterns: [...DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS] },
    sca: { ...DEFAULT_SCA },
    ai: { ...DEFAULT_AI },
    // host / port / database left unset: PGHOST / PGPORT / PGDATABASE, else DEFAULT_HISTORY's.
    history: { schema: DEFAULT_HISTORY.schema, connectTimeoutMs: DEFAULT_HISTORY.connectTimeoutMs },
    email: emailConfig(undefined),
    queue: queueConfig(undefined),
    triage: triageConfig(undefined),
  };
}

export function loadConfig(rootDir: string): ScanxConfig {
  const file = join(rootDir, "scanx.yaml");
  if (!existsSync(file)) return defaults();
  return buildConfig(parseYamlFile(file, "scanx.yaml"));
}

/**
 * True when `<rootDir>/scanx.yaml` names `analyzers` itself — a non-empty
 * list, not a null or empty value that leaves the default list — so the
 * worker's own config then decides what a queued scan runs.
 */
export function configNamesAnalyzers(rootDir: string): boolean {
  const file = join(rootDir, "scanx.yaml");
  if (!existsSync(file)) return false;
  const raw = parseYamlFile(file, "scanx.yaml");
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return false;
  const a = (raw as Record<string, unknown>).analyzers;
  return Array.isArray(a) && a.length > 0;
}

/**
 * The analyzers a run uses when none are named on the command line: the
 * config's list, plus sca when `sca.enabled` is on (so enabling dependency
 * scanning does not require restating the whole list). Off by default, so a
 * default scan is unchanged.
 */
export function defaultAnalyzers(config: ScanxConfig): AnalyzerName[] {
  return config.sca.enabled && !config.analyzers.includes("sca") ? [...config.analyzers, "sca"] : config.analyzers;
}

/** A config file's parsed YAML (null for an empty file). */
function parseYamlFile(file: string, label: string): unknown {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (err) {
    throw new Error(`Failed to read config file ${file}: ${(err as NodeJS.ErrnoException).code ?? (err as Error).message}`);
  }
  try {
    return parse(text);
  } catch (err) {
    throw new Error(`Failed to parse ${label}: ${(err as Error).message}`);
  }
}

/** Loads and validates one specific config file (`scanx scan --config <file>`); a missing file is an error. */
export function loadConfigFile(file: string): ScanxConfig {
  return buildConfig(parseYamlFile(file, file));
}

/**
 * `--config <central file>`: the central file is the configuration. The scanned
 * repository's own `scanx.yaml` (if any) may only ADD `exclude` entries; every
 * other key in it is ignored (listed in `ignoredKeys`, sorted) and never
 * validated. `repoExcludes` are the entries the repo added (not already in the
 * central list), in order.
 */
export function loadCentralConfig(
  centralFile: string, rootDir: string,
): { config: ScanxConfig; repoExcludes: string[]; ignoredKeys: string[] } {
  const config = loadConfigFile(centralFile);
  const repoFile = join(rootDir, "scanx.yaml");
  if (!existsSync(repoFile)) return { config, repoExcludes: [], ignoredKeys: [] };
  const raw = parseYamlFile(repoFile, repoFile);
  if (raw === null || raw === undefined) return { config, repoExcludes: [], ignoredKeys: [] };
  if (typeof raw !== "object" || Array.isArray(raw)) throw new Error(`Invalid ${repoFile}: expected a mapping of keys`);
  const obj = raw as Record<string, unknown>;
  const ex = obj.exclude;
  if (ex !== undefined && ex !== null && !(Array.isArray(ex) && ex.every((e) => typeof e === "string" && e.trim() !== ""))) {
    throw new Error(`Invalid exclude value '${JSON.stringify(ex)}' in ${repoFile}: expected a list of glob patterns`);
  }
  const repoExcludes = [...new Set(((ex as string[] | null | undefined) ?? []).filter((e) => !config.exclude.includes(e)))];
  return {
    config: { ...config, exclude: [...config.exclude, ...repoExcludes] },
    repoExcludes,
    ignoredKeys: Object.keys(obj).filter((k) => k !== "exclude").sort(),
  };
}

/** Validates the `email:` block (every error names its key) and merges it over the defaults. */
function emailConfig(raw: unknown): EmailConfig {
  const e = (raw ?? {}) as Record<string, unknown>;
  const fail = (k: string, expected: string): never => {
    throw new Error(`Invalid email.${k} value '${JSON.stringify(e[k])}' in scanx.yaml: expected ${expected}`);
  };
  const skip = e.skipRecipients;
  if (skip !== undefined && !(Array.isArray(skip) && skip.every((p) => typeof p === "string" && p.trim() !== ""))) {
    throw new Error(`Invalid email.skipRecipients value '${String(skip)}' in scanx.yaml: expected a list of non-empty strings`);
  }
  const timeout = e.timeoutMs;
  if (timeout !== undefined && !(typeof timeout === "number" && timeout > 0)) {
    throw new Error(`Invalid email.timeoutMs value '${String(timeout)}' in scanx.yaml: expected a positive number`);
  }
  if (e.mode !== undefined && !(EMAIL_MODES as unknown[]).includes(e.mode)) fail("mode", EMAIL_MODES.join(" or "));
  // A YAML 1.1 reading of a bare `off` is false: it means `off`.
  const digest = e.digest === false ? "off" : e.digest;
  if (digest !== undefined && digest !== "weekly" && digest !== "off") fail("digest", "weekly or off");
  if (e.digestDay !== undefined && !(DIGEST_DAYS as unknown[]).includes(e.digestDay)) fail("digestDay", DIGEST_DAYS.join(", "));
  const hour = e.digestHourUtc;
  if (hour !== undefined && !(typeof hour === "number" && Number.isInteger(hour) && hour >= 0 && hour <= 23)) {
    fail("digestHourUtc", "an hour 0-23 (UTC)");
  }
  const catchUp = e.digestCatchUpHours;
  if (catchUp !== undefined && !(typeof catchUp === "number" && Number.isInteger(catchUp) && catchUp >= 0 && catchUp <= 168)) {
    fail("digestCatchUpHours", "a whole number of hours 0-168");
  }
  return {
    skipRecipients: [...DEFAULT_EMAIL_SKIP, ...((skip as string[] | undefined) ?? [])],
    timeoutMs: (timeout as number | undefined) ?? DEFAULT_EMAIL.timeoutMs,
    mode: (e.mode as EmailMode | undefined) ?? DEFAULT_EMAIL.mode,
    digest: (digest as "weekly" | "off" | undefined) ?? DEFAULT_EMAIL.digest,
    digestDay: (e.digestDay as DigestDay | undefined) ?? DEFAULT_EMAIL.digestDay,
    digestHourUtc: (hour as number | undefined) ?? DEFAULT_EMAIL.digestHourUtc,
    digestCatchUpHours: (catchUp as number | undefined) ?? DEFAULT_EMAIL.digestCatchUpHours,
  };
}

/** Validates the `triage:` block and merges it over the defaults. */
function triageConfig(raw: unknown): TriageConfig {
  const t = (raw ?? {}) as Record<string, unknown>;
  const days = t.maxAcceptDays;
  if (days !== undefined && !(typeof days === "number" && Number.isInteger(days) && days > 0)) {
    throw new Error(`Invalid triage.maxAcceptDays value '${JSON.stringify(days)}' in scanx.yaml: expected a positive whole number of days`);
  }
  return { maxAcceptDays: (days as number | undefined) ?? DEFAULT_TRIAGE.maxAcceptDays };
}

/** Validates a parsed config file and merges it over the defaults. */
function buildConfig(raw: unknown): ScanxConfig {
  const user = (raw ?? {}) as Partial<ScanxConfig>;
  if (user.failOn !== undefined && !isSeverity(user.failOn)) {
    throw new Error(
      `Invalid failOn value '${String(user.failOn)}' in scanx.yaml: expected one of ` +
      `${SEVERITY_ORDER.join(", ")} (lowercase only)`,
    );
  }
  // A budget of 0 (or a negative/NaN/Infinity one) is not a "tighter" budget:
  // it silently disarms or corrupts the sast link-time warning, so it is a
  // config error rather than a clamped value. Same shape as the ai.* checks.
  const userBudget = user.sast?.linkBudgetMs;
  if (
    userBudget !== undefined &&
    !(typeof userBudget === "number" && Number.isFinite(userBudget) && userBudget > 0)
  ) {
    throw new Error(
      `Invalid sast.linkBudgetMs value '${String(userBudget)}' in scanx.yaml: ` +
      `expected a positive, finite number of milliseconds`,
    );
  }
  // Same shape as the budget check, with one deliberate difference: 0 IS a
  // meaningful value here (it turns dispatch fan-out off), so only negative,
  // fractional, non-finite or non-numeric caps are config errors.
  const userFanout = user.sast?.linkFanoutMax;
  if (
    userFanout !== undefined &&
    !(typeof userFanout === "number" && Number.isInteger(userFanout) && userFanout >= 0)
  ) {
    throw new Error(
      `Invalid sast.linkFanoutMax value '${String(userFanout)}' in scanx.yaml: ` +
      `expected a non-negative, finite integer (0 disables dispatch fan-out)`,
    );
  }
  // Identical contract to linkFanoutMax: 0 is meaningful (no raw bound).
  const userRawWidth = user.sast?.linkRawWidthMax;
  if (
    userRawWidth !== undefined &&
    !(typeof userRawWidth === "number" && Number.isInteger(userRawWidth) && userRawWidth >= 0)
  ) {
    throw new Error(
      `Invalid sast.linkRawWidthMax value '${String(userRawWidth)}' in scanx.yaml: ` +
      `expected a non-negative, finite integer (0 removes the raw-width bound)`,
    );
  }
  const userSkipTests = user.sast?.skipTests;
  if (userSkipTests !== undefined && typeof userSkipTests !== "boolean") {
    throw new Error(`Invalid sast.skipTests value '${String(userSkipTests)}' in scanx.yaml: expected true or false`);
  }
  const userTestDirs = user.sast?.testDirs;
  if (
    userTestDirs !== undefined &&
    !(Array.isArray(userTestDirs) &&
      userTestDirs.every((d) => typeof d === "string" && d.length > 0 && !/[\\/]/.test(d)))
  ) {
    throw new Error(
      `Invalid sast.testDirs value '${JSON.stringify(userTestDirs)}' in scanx.yaml: ` +
      `expected a list of directory names (no path separators)`,
    );
  }
  const fpSast = sastTuning(user.sast as Record<string, unknown> | undefined);
  const userUnlinked = (user.sast as { views?: { modelSourceWhenUnlinked?: unknown } } | undefined)?.views?.modelSourceWhenUnlinked;
  if (userUnlinked !== undefined && typeof userUnlinked !== "boolean") {
    throw new Error(`Invalid sast.views.modelSourceWhenUnlinked value '${String(userUnlinked)}' in scanx.yaml: expected true or false`);
  }
  const secrets = secretsConfig((user as { secrets?: unknown }).secrets);
  const userSca = user.sca;
  if (userSca?.enabled !== undefined && typeof userSca.enabled !== "boolean") {
    throw new Error(`Invalid sca.enabled value '${String(userSca.enabled)}' in scanx.yaml: expected true or false`);
  }
  if (userSca?.dbPath !== undefined && !(typeof userSca.dbPath === "string" && userSca.dbPath.trim() !== "")) {
    throw new Error(`Invalid sca.dbPath value '${String(userSca.dbPath)}' in scanx.yaml: expected a directory path`);
  }
  if (userSca?.feedUrl !== undefined && !(typeof userSca.feedUrl === "string" && /^https?:\/\/\S+$/.test(userSca.feedUrl))) {
    throw new Error(`Invalid sca.feedUrl value '${String(userSca.feedUrl)}' in scanx.yaml: expected an http(s) URL`);
  }
  const userAi = user.ai;
  if (userAi?.provider !== undefined && !isAiProvider(userAi.provider)) {
    throw new Error(
      `Invalid ai.provider value '${String(userAi.provider)}' in scanx.yaml: expected one of ` +
      `${AI_PROVIDERS.join(", ")}`,
    );
  }
  if (userAi?.batchSize !== undefined && !(typeof userAi.batchSize === "number" && userAi.batchSize > 0)) {
    throw new Error(`Invalid ai.batchSize value '${String(userAi.batchSize)}' in scanx.yaml: expected a positive number`);
  }
  if (userAi?.timeoutMs !== undefined && !(typeof userAi.timeoutMs === "number" && userAi.timeoutMs > 0)) {
    throw new Error(`Invalid ai.timeoutMs value '${String(userAi.timeoutMs)}' in scanx.yaml: expected a positive number`);
  }
  if (
    userAi?.demoteBelowConfidence !== undefined &&
    !(typeof userAi.demoteBelowConfidence === "number" && userAi.demoteBelowConfidence >= 0 && userAi.demoteBelowConfidence <= 1)
  ) {
    throw new Error(
      `Invalid ai.demoteBelowConfidence value '${String(userAi.demoteBelowConfidence)}' in scanx.yaml: ` +
      `expected a number between 0 and 1`,
    );
  }
  const userHist = user.history as Partial<HistoryConfig> | undefined;
  if (userHist?.enabled !== undefined && typeof userHist.enabled !== "boolean") {
    throw new Error(`Invalid history.enabled value '${String(userHist.enabled)}' in scanx.yaml: expected true or false`);
  }
  for (const k of ["dbUrl", "path", "host", "database", "project", "mainBranch"] as const) {
    const v = userHist?.[k];
    if (v !== undefined && !(typeof v === "string" && v.trim() !== "")) {
      throw new Error(`Invalid history.${k} value '${String(v)}' in scanx.yaml: expected a non-empty string`);
    }
  }
  if (userHist?.repoId !== undefined && !((typeof userHist.repoId === "string" && userHist.repoId.trim() !== "") || typeof userHist.repoId === "number")) {
    throw new Error(`Invalid history.repoId value '${String(userHist.repoId)}' in scanx.yaml: expected a non-empty string`);
  }
  if (userHist?.port !== undefined && !(Number.isInteger(userHist.port) && userHist.port >= 1 && userHist.port <= 65535)) {
    throw new Error(`Invalid history.port value '${String(userHist.port)}' in scanx.yaml: expected an integer 1-65535`);
  }
  if (userHist?.schema !== undefined && !(typeof userHist.schema === "string" && HISTORY_SCHEMA_NAME.test(userHist.schema))) {
    throw new Error(
      `Invalid history.schema value '${String(userHist.schema)}' in scanx.yaml: expected a lowercase identifier ([a-z_][a-z0-9_]*)`,
    );
  }
  if (userHist?.connectTimeoutMs !== undefined && !(typeof userHist.connectTimeoutMs === "number" && userHist.connectTimeoutMs > 0)) {
    throw new Error(`Invalid history.connectTimeoutMs value '${String(userHist.connectTimeoutMs)}' in scanx.yaml: expected a positive number`);
  }
  const email = emailConfig(user.email);
  const triage = triageConfig((user as { triage?: unknown }).triage);
  const queue = queueConfig((user as { queue?: unknown }).queue);
  return {
    analyzers: [...(user.analyzers ?? DEFAULT_ANALYZERS)],
    failOn: user.failOn ?? DEFAULT_FAIL_ON,
    exclude: [...DEFAULT_EXCLUDES, ...(user.exclude ?? [])],
    rules: { ...(user.rules ?? {}) },
    internalPackagePrefixes: [...(user.internalPackagePrefixes ?? [])],
    sast: {
      linkBudgetMs: user.sast?.linkBudgetMs ?? DEFAULT_LINK_BUDGET_MS,
      linkFanoutMax: user.sast?.linkFanoutMax ?? DEFAULT_LINK_FANOUT_MAX,
      linkRawWidthMax: user.sast?.linkRawWidthMax ?? DEFAULT_LINK_RAW_WIDTH_MAX,
      skipTests: user.sast?.skipTests ?? true,
      testDirs: [...(userTestDirs ?? DEFAULT_SAST_TEST_DIRS)],
      views: { modelSourceWhenUnlinked: userUnlinked ?? true },
      ...fpSast,
    },
    secrets,
    sca: {
      enabled: userSca?.enabled ?? DEFAULT_SCA.enabled,
      dbPath: userSca?.dbPath ?? DEFAULT_SCA.dbPath,
      feedUrl: userSca?.feedUrl ?? DEFAULT_SCA.feedUrl,
    },
    ai: {
      enabled: userAi?.enabled ?? DEFAULT_AI.enabled,
      provider: userAi?.provider ?? DEFAULT_AI.provider,
      ...(userAi?.model !== undefined ? { model: userAi.model } : {}),
      ...(userAi?.baseUrl !== undefined ? { baseUrl: userAi.baseUrl } : {}),
      batchSize: userAi?.batchSize ?? DEFAULT_AI.batchSize,
      timeoutMs: userAi?.timeoutMs ?? DEFAULT_AI.timeoutMs,
      ...(userAi?.demoteBelowConfidence !== undefined ? { demoteBelowConfidence: userAi.demoteBelowConfidence } : {}),
    },
    history: {
      ...(userHist?.enabled !== undefined ? { enabled: userHist.enabled } : {}),
      ...(userHist?.dbUrl !== undefined ? { dbUrl: userHist.dbUrl } : {}),
      ...(userHist?.path !== undefined ? { path: userHist.path } : {}),
      // Unset keys stay unset so PGHOST / PGPORT / PGDATABASE can apply (see @scanx-sec/history settings).
      ...(userHist?.host !== undefined ? { host: userHist.host } : {}),
      ...(userHist?.port !== undefined ? { port: userHist.port } : {}),
      ...(userHist?.database !== undefined ? { database: userHist.database } : {}),
      ...(userHist?.project !== undefined ? { project: userHist.project } : {}),
      ...(userHist?.repoId !== undefined ? { repoId: String(userHist.repoId) } : {}),
      ...(userHist?.mainBranch !== undefined ? { mainBranch: userHist.mainBranch } : {}),
      schema: userHist?.schema ?? DEFAULT_HISTORY.schema,
      connectTimeoutMs: userHist?.connectTimeoutMs ?? DEFAULT_HISTORY.connectTimeoutMs,
    },
    email,
    queue,
    triage,
  };
}

/** `sast.lookupCalls` / `sast.taintGuards` / `sast.summaryRounds` (FP tuning R4 / R5 / R4a), validated. */
function sastTuning(raw: Record<string, unknown> | undefined): Pick<SastConfig, "lookupCalls" | "taintGuards" | "summaryRounds"> {
  const lookupCalls = raw?.lookupCalls;
  if (lookupCalls !== undefined) {
    const isRe = (v: unknown) => { if (typeof v !== "string" || v === "") return false; try { new RegExp(v); return true; } catch { return false; } };
    const ok = isRe(lookupCalls) || (lookupCalls !== null && typeof lookupCalls === "object" && !Array.isArray(lookupCalls)
      && Object.values(lookupCalls).every(isRe));
    if (!ok) throw new Error(`Invalid sast.lookupCalls value '${JSON.stringify(lookupCalls)}' in scanx.yaml: expected a regular expression of call names, or a mapping of language to one`);
  }
  const guards = raw?.taintGuards;
  if (guards !== undefined && !(
    guards !== null && typeof guards === "object" && !Array.isArray(guards)
    && Object.values(guards).every((v) => Array.isArray(v) && v.every((n) => typeof n === "string" && /^[A-Za-z_$][\w$]*$/.test(n)))
  )) {
    throw new Error(`Invalid sast.taintGuards value '${JSON.stringify(guards)}' in scanx.yaml: expected a mapping of rule category to a list of method names`);
  }
  const rounds = raw?.summaryRounds;
  if (rounds !== undefined && !(typeof rounds === "number" && Number.isInteger(rounds) && rounds >= 1 && rounds <= 50)) {
    throw new Error(`Invalid sast.summaryRounds value '${String(rounds)}' in scanx.yaml: expected an integer from 1 to 50`);
  }
  const taintGuards: Record<string, string[]> = {};
  for (const [k, v] of Object.entries((guards as Record<string, string[]> | undefined) ?? {})) taintGuards[k] = [...v];
  return {
    ...(lookupCalls !== undefined ? { lookupCalls: typeof lookupCalls === "string" ? lookupCalls : { ...(lookupCalls as Record<string, string>) } } : {}),
    taintGuards,
    summaryRounds: (rounds as number | undefined) ?? DEFAULT_SUMMARY_ROUNDS,
  };
}

/** `secrets:` (FP tuning S2 / S4), validated; unset keys take the defaults. */
function secretsConfig(raw: unknown): SecretsConfig {
  if (raw !== undefined && raw !== null && (typeof raw !== "object" || Array.isArray(raw)))
    throw new Error(`Invalid secrets value '${JSON.stringify(raw)}' in scanx.yaml: expected a mapping`);
  const r = (raw ?? {}) as { testSeverity?: unknown; valueAllowPatterns?: unknown };
  if (r.testSeverity !== undefined && !isSeverity(r.testSeverity))
    throw new Error(
      `Invalid secrets.testSeverity value '${String(r.testSeverity)}' in scanx.yaml: expected one of ${SEVERITY_ORDER.join(", ")}`,
    );
  const pats = r.valueAllowPatterns;
  if (pats !== undefined) {
    const ok = Array.isArray(pats) && pats.every((p) => {
      if (typeof p !== "string" || p === "") return false;
      try { new RegExp(p); return true; } catch { return false; }
    });
    if (!ok)
      throw new Error(
        `Invalid secrets.valueAllowPatterns value '${JSON.stringify(pats)}' in scanx.yaml: expected a list of regular expressions`,
      );
  }
  return {
    testSeverity: (r.testSeverity as Severity | undefined) ?? DEFAULT_SECRETS.testSeverity,
    valueAllowPatterns: [...((pats as string[] | undefined) ?? DEFAULT_SECRETS_VALUE_ALLOW_PATTERNS)],
  };
}

export function defaultConfigYaml(): string {
  return [
    "# scanx configuration",
    "failOn: high            # critical | high | medium | low",
    "analyzers: [secrets, sast]   # add sca for dependency advisories (or set sca.enabled)",
    "exclude: []             # extra glob patterns (defaults already exclude node_modules etc.)",
    "rules: {}               # per-rule overrides: { <rule-id>: { enabled: false, severity: medium } }",
    "internalPackagePrefixes: []  # e.g. ['@yourorg/'] for dependency-confusion checks",
    "sast:",
    "  linkBudgetMs: 30000   # warn (never abort) when cross-file linking exceeds this",
    "  linkFanoutMax: 3      # max flow-bearing same-name callees an ambiguous call fans out to (0 disables)",
    "  linkRawWidthMax: 12   # max total same-name candidates (flow-less included) before fan-out is skipped; 0 = no bound",
    "  skipTests: true       # sast ignores test code (test dirs + *_test.go, *.spec.ts, FooTest.java...); secrets still scans it (at secrets.testSeverity)",
    "  # testDirs: [test, tests, __tests__, __mocks__, spec, testdata]   # directory names that mark test code (replaces the default)",
    "  # views:",
    "  #   modelSourceWhenUnlinked: true   # a view no controller render links to keeps Model as a taint source",
    "  # lookupCalls: 'query|queryFor\\w+|find\\w*|get\\w*ById'   # stored-data lookups (taint.lookups), anchored; or per language: { java: '...' }; unset = each language's list",
    "  # taintGuards:             # guard methods per rule category, when a guard is not summarized as one",
    "  #   ssrf: [requireSafeTarget]",
    "  # summaryRounds: 4         # fixed-point rounds of per-file call summaries (return values, guards)",
    "# secrets:",
    "#   testSeverity: low         # secrets in test code (sast.testDirs, fixtures/, *Test.java, *.spec.ts) are reported at this severity",
    "#   valueAllowPatterns:       # credential-named values that are names, not secrets (a list REPLACES the default)",
    "#     - '^(/[\\w.{}-]{1,24}){2,}/?$'               # URL / route paths (2+ short segments)",
    "#     - '^[a-z0-9_]+(\\.[a-z0-9_-]+)+$'            # dotted identifiers (event names, message keys)",
    "#     - '^[A-Z][A-Z0-9]*(_[A-Z0-9]+){2,}$'         # UPPER_SNAKE names with two or more underscores",
    "#     - '^(\\.{0,2}/)?([\\w.-]+/)+[\\w.-]+\\.[A-Za-z][A-Za-z0-9]{0,7}$'   # file paths with an extension",
    "# sca:",
    "#   enabled: false            # dependency advisories: run `scanx sca update` first (the only network access)",
    "#   dbPath: ~/.cache/scanx/osv",
    "# ai:",
    "#   enabled: false",
    "#   provider: claude          # claude | openai-compatible",
    "#   model: claude-opus-5     # optional: provider-specific default otherwise",
    "#   baseUrl: https://...      # required for openai-compatible",
    "#   batchSize: 10",
    "#   timeoutMs: 60000",
    "#   demoteBelowConfidence: 0.3  # optional: demote findings below this confidence to info",
    "# history:                    # on by default: every scan is recorded in a built-in database, no server needed",
    "#   enabled: true             # false (or env SCANX_HISTORY=off) disables recording",
    "#   path: ~/.scanx/history    # where the built-in database lives (env SCANX_HISTORY_PATH overrides)",
    "#   # A PostgreSQL server instead (shared history, the scan queue and worker): set SCANX_DB_URL in the",
    "#   # environment (never write credentials here), or name the server:",
    "#   host: localhost           # user/password come from PGUSER / PGPASSWORD or pgpass",
    "#   port: 5432                # of host / port / database, the unset ones: PGHOST / PGPORT / PGDATABASE, else these",
    "#   database: postgres",
    "#   schema: scanx",
    "#   # dbUrl: set SCANX_DB_URL in the environment instead of writing credentials here",
    "#   # project: org/app        # default: normalised git remote, else the folder name",
    "#   # mainBranch: main        # --fail-on-new compares against this branch's latest scan",
    "# email:                      # --email sends the PDF report to the scanned commit's committer (its author if the committer is no-reply)",
    "#   # SMTP settings come from the environment only: SCANX_SMTP_HOST, SCANX_SMTP_PORT,",
    "#   # SCANX_SMTP_USER, SCANX_SMTP_PASSWORD, SCANX_SMTP_FROM",
    "#   skipRecipients: []        # added to the built-in no-reply patterns (noreply@*, no-reply@*, *@users.noreply.github.com)",
    "#   timeoutMs: 30000          # SMTP connect / greeting / socket timeout",
    "#   mode: new-only            # new-only: mail a scan only when it has findings the branch's previous scan lacked; always: every scan",
    "#   digest: weekly            # weekly: the worker mails each committer ONE digest of their open findings; off: never",
    "#   digestDay: mon            # sun | mon | tue | wed | thu | fri | sat (UTC)",
    "#   digestHourUtc: 7          # 0-23 UTC",
    "#   digestCatchUpHours: 24    # a worker started later than this after an unsent slot skips that week (0-168)",
    "# triage:                     # false positive / accepted risk decisions (scanx triage, or a dashboard of your own)",
    "#   maxAcceptDays: 90         # an accepted risk must expire within this many days",
    "# queue:                      # `scanx queue` / `scanx worker` (organisation scanning)",
    "#   # secrets come from the environment (or the worker's --env-file) only: SCANX_DB_URL,",
    "#   # SCANX_GITHUB_TOKEN[_<OWNER>], SCANX_AZDO_TOKEN[_<ORG>], SCANX_GITHUB_WEBHOOK_SECRET, SCANX_AZDO_HOOK_USER / _PASSWORD",
    "#   allowedRepos: []          # repo URL patterns that may be scanned, e.g. ['https://github.com/yourorg/*']; empty = none",
    "#   deniedRepos: []           # patterns never scanned even when allowedRepos matches, e.g. the scanner's own repo",
    "#   workDir: .scanx-work      # repo mirrors and per-job checkouts",
    "#   concurrency: 2            # jobs one worker runs at once",
    "#   pollMs: 5000              # fallback poll when no queue notification arrives",
    "#   heartbeatMs: 10000        # running-job heartbeat (and stale sweep) interval",
    "#   staleAfterMs: 60000       # a running request with an older heartbeat is requeued",
    "#   maxAttempts: 3            # attempts before a request fails for good",
    "#   jobTimeoutMs: 3600000     # a job running longer is stopped and failed",
    "#   graceMs: 300000           # on stop, running jobs may finish this long before being requeued",
    "#   listenHost: 127.0.0.1     # webhook listener address (keep it on the internal network)",
    "#   listenPort: 8088          # serve the push webhooks (and /healthz) on this port (worker --listen overrides); unset = off",
    "#   maxBodyBytes: 1048576     # larger webhook bodies are rejected",
    "#   maxConnections: 64        # simultaneous webhook connections (more are refused)",
    "#   killGraceMs: 5000         # a killed scan process (timeout / stop) gets this long after SIGTERM",
    "#   allowedEmailDomains: []   # e.g. [yourorg.com]: --email-to overrides must match (empty = refused); committers outside are not mailed",
    "#   passEnv: []               # extra env variable names for the scan process (e.g. [HTTPS_PROXY]); it gets an allowlist only",
    "#   logWarningsMax: 20        # a finished job's warnings the worker logs (the rest are counted; all are in the report)",
    "",
  ].join("\n");
}
