import { join } from "node:path";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import {
  loadConfig, loadCentralConfig, loadBaseline, writeBaseline, runAnalyzers, processFindings,
  applySuppressions, shouldFail, isSeverity, SEVERITY_ORDER, defaultAnalyzers,
  type Analyzer, type AnalyzerName, type Severity, type Finding, type SastConfig, type ScanxConfig, type HistoryConfig, type AiConfig, type EmailMode,
  type ScaConfig,
} from "@scanx-sec/core";
import { SecretsAnalyzer } from "@scanx-sec/secrets";
import { ScaAnalyzer } from "@scanx-sec/sca";
import { SastAnalyzer, isTestFileName } from "@scanx-sec/sast";
import type { Rule, PatternClause } from "@scanx-sec/rules-engine";
import type { LanguageId } from "@scanx-sec/parser";
import { ConsoleReporter, JsonReporter, SarifReporter, type ScanReport } from "@scanx-sec/reporters";
import { discoverFiles } from "./discover.js";
import { loadDiscoveredRules } from "./rules-discovery.js";
import { createTriageTransform, type TransformFindings } from "./ai-triage.js";
import { afterScan, applyTriage, type ScanIdentity, type TriageOutcome } from "./history-hook.js";
import { maskUrl, resolveIdentity } from "@scanx-sec/history";
import { PDF_NEEDS_OUTPUT, PdfWriteError, sourceLineReader, writePdfFile } from "./pdf-output.js";
import { emailDomainAllowed, emailReport, reportFilename, reportRecipient } from "./email.js";
import { basename } from "node:path";
import { renderPdf } from "@scanx-sec/reporters";
import type { PdfStatus } from "@scanx-sec/reporters";

export { discoverFiles };

/** Read once at module load, not per scan — this package's own version, for
 * the SARIF reporter's `tool.driver.version` (see packages/reporters/src/sarif.ts:
 * that package has no business locating this one's package.json itself). */
const require = createRequire(import.meta.url);
const CLI_VERSION = (require("../package.json") as { version: string }).version;
export { SCANX_VERSION } from "./version.js";

/** The sast factory needs this per scan; every other analyzer ignores it. */
interface LoadedRules { rules: Rule[]; extraSources: Map<LanguageId, PatternClause[]> }

const ANALYZERS: Partial<Record<AnalyzerName, (loaded: LoadedRules, sast: SastConfig) => Analyzer>> = {
  // The sast executors know each language's test-file names (FooTest.java): secrets reports those at secrets.testSeverity.
  secrets: () => new SecretsAnalyzer({ isTestFile: isTestFileName }),
  // `loaded` is discovered once per scan/baseline run (see `loadDiscoveredRules`
  // calls below) — built-in starter pack plus any repo `.scanx/rules/**` packs.
  // `sast` is `ScanxConfig.sast` verbatim (link budget + dispatch fan-out cap + raw-width bound:
  // see the two call sites below); every other analyzer ignores it.
  sast: (loaded, sast) => new SastAnalyzer({ ...loaded, ...sast }),
  sca: () => new ScaAnalyzer(),
};

export { defaultAnalyzers };

/**
 * The analyzer names this build can actually run, in registry order. Exported so
 * `--help`, docs and tests all read the same list the registry resolves against.
 */
export const AVAILABLE_ANALYZERS: AnalyzerName[] = Object.keys(ANALYZERS) as AnalyzerName[];

export interface ScanOptions {
  rootDir: string;
  /** `--config`: a central config file used instead of the repo's scanx.yaml (which may then only add excludes). */
  configFile?: string;
  failOn?: Severity;
  analyzers?: AnalyzerName[];
  format?: "console" | "json" | "sarif" | "pdf";
  /** `--output`: where `--format pdf` writes the report (required for pdf). */
  output?: string;
  /** `--email`: send the PDF report to the scanned commit's committer, or its author when the committer is a no-reply address (SMTP from SCANX_SMTP_*). */
  email?: boolean;
  /** `--email-to`: send it to this address instead. */
  emailTo?: string;
  /** Overrides `email.mode` (queued scans: the worker's mode, never the scanned repo's). */
  emailMode?: EmailMode;
  /** `--require-email`: a report that could not be emailed is exit code 2. */
  requireEmail?: boolean;
  strict?: boolean;
  baselinePath?: string;
  /** `--ai`: forces `cfg.ai.enabled = true` for this run only. */
  ai?: boolean;
  /** Scan history: record this scan (default true; `--no-record` sets false). */
  record?: boolean;
  /** `--require-history`: a history failure is exit code 2. */
  requireHistory?: boolean;
  /** `--fail-on-new`: fail on findings absent from the latest recorded main-branch scan. */
  failOnNew?: boolean;
  /** `--branch`: overrides the branch git reports (detached CI checkouts). */
  branch?: string;
  /** The environment history settings are read from; `runScan` defaults it to `process.env`. */
  env?: Record<string, string | undefined>;
  /**
   * The scan worker's history connection (enabled / dbUrl / host / port /
   * database / schema / connectTimeoutMs), used instead of the scanned repo's
   * own scanx.yaml values — a queued repo cannot redirect or disable recording.
   */
  historyOverride?: Pick<HistoryConfig,
    "enabled" | "dbUrl" | "host" | "port" | "database" | "schema" | "connectTimeoutMs" | "project" | "repoId" | "mainBranch">;
  /** The scan worker's `ai` block, used instead of the scanned repo's (a queued repo cannot turn AI on or pick its endpoint). */
  aiOverride?: AiConfig;
  /** The scan worker's advisory database, used instead of the scanned repo's `sca.dbPath` (`~` = the worker's home). */
  scaOverride?: Pick<ScaConfig, "dbPath">;
  /** Queued scans: when non-empty, only recipients in these domains are mailed (committer or --email-to). */
  emailDomains?: string[];
  /** `--scan-id-file`: write the recorded scan id here (not written when the scan was not recorded). */
  scanIdFile?: string;
  /** Aborted (worker timeout / stop): nothing is recorded or emailed after this fires. */
  signal?: AbortSignal;
}

/** What an `afterReport` hook may change about a finished scan before it is printed. */
export interface AfterReportResult {
  /** A new exit code, or null to keep the report's. */
  exitCode: 0 | 1 | 2 | null;
  /** `--fail-on-new` result: printed after the report (console) / as `newSinceMain` (json). */
  newSinceMain: { mainBranch: string; scanId: number; findings: Finding[] } | null;
  /** Lines for stderr — never mixed into the report. */
  stderr: string[];
  /** This scan against the previous recorded one (PDF report). */
  status?: PdfStatus;
  /** The recorded scan's id. */
  scanId?: number;
}

/** Hooks that let a caller (currently: `runScan`'s AI-triage and scan-history
 * compositions) observe/transform the pipeline without `runScanWith` itself
 * knowing anything about AI or history. */
export interface ScanHooks {
  /** Runs AFTER baseline/suppression filtering and BEFORE the fail-on gate,
   * so a transform (e.g. AI-driven demotion) affects the exit code. */
  transformFindings?: TransformFindings;
  /** Runs after `transformFindings` and BEFORE the fail-on gate: removes actively triaged findings. */
  triage?: (findings: Finding[]) => Promise<TriageOutcome>;
  /** Runs after the report is built and BEFORE it is formatted (scan history). */
  afterReport?: (report: ScanReport, ctx: { config: ScanxConfig; startedAt: Date; finishedAt: Date }) => Promise<AfterReportResult>;
}

export interface ScanResult {
  exitCode: 0 | 1 | 2;
  output: string;
  /** Messages for stderr (scan history notes / warnings). */
  stderr: string[];
  /** The scan history id this scan was recorded under (absent when not recorded). */
  scanId?: number;
  /**
   * `--email`: what became of the report mail in one line ("sent to a@b.test",
   * "not sent (no new findings since scan #12)"), and the stderr lines saying so.
   */
  email?: { outcome: string; stderr: string[] };
}

/**
 * The scan's configuration: the repo's own scanx.yaml, or with `--config` the
 * central file — then the repo file may only add `exclude` entries (listed in
 * `repoExcludes`) and one note names the keys of it that were ignored.
 */
export function loadScanConfig(rootDir: string, configFile?: string): { config: ScanxConfig; repoExcludes?: string[]; notes: string[] } {
  if (configFile === undefined) return { config: loadConfig(rootDir), notes: [] };
  const c = loadCentralConfig(configFile, rootDir);
  return {
    config: c.config,
    repoExcludes: c.repoExcludes,
    notes: c.ignoredKeys.length === 0 ? [] : [
      `scanx: --config ${configFile}: ignoring these keys of ${join(rootDir, "scanx.yaml")} (only exclude is used): ${c.ignoredKeys.join(", ")}`,
    ],
  };
}

/** Loads config and folds the `--fail-on` override in, validating it fail-closed. */
function resolveConfig(opts: ScanOptions) {
  const loaded = loadScanConfig(opts.rootDir, opts.configFile);
  const config = loaded.config;
  if (opts.scaOverride) config.sca = { ...config.sca, ...opts.scaOverride };
  if (opts.failOn !== undefined) {
    if (!isSeverity(opts.failOn)) {
      throw new Error(
        `invalid --fail-on value '${String(opts.failOn)}': expected one of ` +
        `${SEVERITY_ORDER.join(", ")} (lowercase only)`,
      );
    }
    config.failOn = opts.failOn;
  }
  return loaded;
}

/**
 * Turns requested analyzer names into instances, reporting the ones this build
 * cannot run. Throws when nothing is left: scanning nothing and exiting 0 would
 * be a green light over an unscanned repo.
 */
function resolveAnalyzers(
  requested: AnalyzerName[], loaded: LoadedRules, sast: SastConfig,
): { analyzers: Analyzer[]; notes: string[] } {
  const notes = requested.filter((n) => !ANALYZERS[n])
    .map((n) => `analyzer '${n}' is not available in this build`);
  const analyzers = requested.map((n) => ANALYZERS[n]?.(loaded, sast)).filter((a): a is Analyzer => !!a);
  if (analyzers.length === 0) throw new Error(`no available analyzers among: ${requested.join(", ")}`);
  return { analyzers, notes };
}

async function collect(analyzers: Analyzer[], opts: ScanOptions, notes: string[] = []) {
  const { config, repoExcludes, notes: configNotes } = resolveConfig(opts);
  const files = await discoverFiles(opts.rootDir, config.exclude);
  const outcome = await runAnalyzers(analyzers, { rootDir: opts.rootDir, files }, config);
  outcome.summary.warnings.push(...notes);
  // After metrics: the key order history export rebuilds (repoExcludes, then triage).
  if (repoExcludes !== undefined) outcome.summary.repoExcludes = repoExcludes;
  return { config, outcome, configNotes };
}

/**
 * Single source of truth for the fatal-error output shape: `{version:"1",error:{message}}`
 * for JSON, plain `scanx: <message>` text otherwise. Used both by runScan's own error
 * path and by the CLI's pre-runScan `--fail-on` validation, so the two never drift apart.
 */
export function formatFatal(message: string, format: ScanOptions["format"]): string {
  if (format === "json") {
    return JSON.stringify({ version: "1", error: { message } }, null, 2);
  }
  return `scanx: ${message}`;
}

/**
 * The scan root must be an existing directory: a mistyped path would otherwise
 * "scan" zero files and exit 0, which reads as a clean result (Plan 13).
 */
export class ScanTargetError extends Error {}

function assertScanRoot(rootDir: string): void {
  let isDir: boolean;
  try {
    isDir = statSync(rootDir).isDirectory();
  } catch {
    throw new ScanTargetError(`scan path ${rootDir} does not exist`);
  }
  if (!isDir) throw new ScanTargetError(`scan path ${rootDir} is not a directory`);
}

/** Checked before any scanning: a PDF needs somewhere to go. */
function assertOutput(opts: ScanOptions): void {
  if (opts.format === "pdf" && !opts.output) throw new ScanTargetError(PDF_NEEDS_OUTPUT);
}

function fatal(format: ScanOptions["format"], err: unknown): { exitCode: 2; output: string; stderr: string[] } {
  const e = err as Error;
  const message = `scanner error: ${e?.message ?? String(err)}`;
  // A bad scan target or output path is a usage error: the message is the whole story.
  if (format === "json" || err instanceof ScanTargetError || err instanceof PdfWriteError) {
    return { exitCode: 2, output: formatFatal(message, format), stderr: [] };
  }
  return { exitCode: 2, output: `${formatFatal(message, format)}\n${e?.stack ?? ""}`.trimEnd(), stderr: [] };
}

/** The report in the requested format, plus the `--fail-on-new` result when there is one. */
function formatReport(report: ScanReport, format: ScanOptions["format"], after: AfterReportResult | null): string {
  if (format === "json") {
    const out = new JsonReporter().format(report);
    if (!after?.newSinceMain) return out;
    // Outside the v1 contract, and only with --fail-on-new: appended after every v1 key.
    const obj = JSON.parse(out) as Record<string, unknown>;
    obj.newSinceMain = after.newSinceMain.findings.map((f) => f.fingerprint);
    return JSON.stringify(obj, null, 2);
  }
  if (format === "sarif") return new SarifReporter({ toolVersion: CLI_VERSION }).format(report);
  const text = new ConsoleReporter().format(report);
  const n = after?.newSinceMain;
  if (!n) return text;
  const lines = n.findings.map((f) => `  ${f.severity} ${f.ruleId} ${f.file}:${f.startLine}`);
  return `${text}\nnew since ${n.mainBranch} (scan #${n.scanId}): ${n.findings.length}${lines.length ? `\n${lines.join("\n")}` : ""}`;
}

/**
 * Runs an explicit list of analyzers — the single scan/report/exit-code code path.
 * `runScan` is the registry-resolving wrapper around it; tests use it directly to
 * inject analyzers (e.g. a failing one) that no registry entry would produce.
 *
 * `notes` are warnings produced before the analyzers ran (currently: names the
 * registry could not resolve), folded into the report's summary.
 *
 * `hooks.transformFindings`, when given, runs AFTER baseline/suppression
 * filtering and BEFORE the fail-on gate below, so e.g. AI-driven demotion
 * changes the exit code. `runScan` composes this from config; `createBaseline`
 * passes no hooks at all — a baseline is never AI-adjusted.
 */
export async function runScanWith(
  analyzers: Analyzer[], opts: ScanOptions, notes: string[] = [], hooks?: ScanHooks,
): Promise<ScanResult> {
  const startedAt = new Date();
  try {
    assertOutput(opts);
    assertScanRoot(opts.rootDir);
    const { config, outcome, configNotes } = await collect(analyzers, opts, notes);
    const baselinePath = opts.baselinePath ?? join(opts.rootDir, ".scanx-baseline.json");
    const piped = processFindings(outcome.findings, { config, baseline: loadBaseline(baselinePath) });
    const sup = applySuppressions(piped.findings, (rel) => {
      try { return readFileSync(join(opts.rootDir, rel), "utf8"); } catch { return null; }
    });
    for (const loc of sup.ignoredWithoutReason)
      outcome.summary.warnings.push(`scanx-ignore at ${loc} has no reason — not suppressed`);

    // A hook (currently: AI triage) must never fail the scan it observes —
    // mirrors the sast linker seam (analyzer.ts): a hook fault degrades to a
    // warning and the untransformed findings, not a fatal error.
    let findings: Finding[] = sup.findings;
    if (hooks?.transformFindings) {
      try {
        findings = await hooks.transformFindings(sup.findings, (m) => outcome.summary.warnings.push(m));
      } catch (err) {
        outcome.summary.warnings.push(
          `findings transform failed: ${(err as Error)?.message ?? String(err)} — findings unmodified`,
        );
        findings = sup.findings;
      }
    }

    // Triage (scan history): actively triaged findings leave the gate, the
    // report, the recording and the email; like the transform, it never fails the scan.
    const triageStderr: string[] = [];
    const triaged = { falsePositive: 0, acceptedRisk: 0 };
    if (hooks?.triage) {
      try {
        const t = await hooks.triage(findings);
        findings = t.findings;
        triaged.falsePositive = t.falsePositive;
        triaged.acceptedRisk = t.acceptedRisk;
        triageStderr.push(...t.stderr);
      } catch (err) {
        triageStderr.push(`scan history: triage not applied: ${maskUrl((err as Error)?.message ?? String(err))}`);
      }
    }
    const triagedCount = triaged.falsePositive + triaged.acceptedRisk;

    const failed = shouldFail(findings, config.failOn);
    const degraded = Object.values(outcome.summary.analyzerStatus).includes("degraded");
    // Computed before formatting so the reporters can describe the outcome honestly.
    const exitCode: 0 | 1 | 2 = failed ? 1 : degraded && opts.strict ? 2 : 0;
    const report: ScanReport = {
      findings,
      summary: { ...outcome.summary, ...(triagedCount > 0 ? { triage: triaged } : {}) },
      stats: { suppressed: sup.suppressed, baselined: piped.baselined,
               deduped: piped.deduped, disabledByConfig: piped.disabledByConfig, triaged: triagedCount },
      failed,
      failOn: config.failOn,
      degraded,
      exitCode,
    };
    // Scan history (gate + record). Like transformFindings it must never fail the
    // scan it observes: a hook fault becomes a stderr line, the report unchanged.
    let after: AfterReportResult | null = null;
    // An aborted scan (worker timeout / stop) records and emails nothing.
    opts.signal?.throwIfAborted();
    if (hooks?.afterReport) {
      try {
        after = await hooks.afterReport(report, { config, startedAt, finishedAt: new Date() });
      } catch (err) {
        after = { exitCode: null, newSinceMain: null, stderr: [`scan history: ${maskUrl((err as Error)?.message ?? String(err))}`] };
      }
    }
    // The report states the exit code the process actually ends with.
    const final: ScanReport = after?.exitCode != null ? { ...report, exitCode: after.exitCode } : report;
    const stderr = [...configNotes, ...triageStderr, ...(after?.stderr ?? [])];
    let finalExit = final.exitCode;
    let output: string;
    let email: ScanResult["email"];
    if (opts.format === "pdf" || opts.email) {
      const { meta: base, committerEmail, authorEmail } = await pdfMeta(opts, config, startedAt);
      const meta = { ...base, ...(after?.status ? { status: after.status } : {}) };
      const pdf = await renderPdf(final, meta);
      output = opts.format === "pdf" ? writePdfFile(pdf, opts.output!) : formatReport(final, opts.format, after);
      const chosen = reportRecipient({
        ...(opts.emailTo ? { explicitTo: opts.emailTo } : {}), committerEmail, authorEmail, skipRecipients: config.email.skipRecipients,
      });
      const recipient = "to" in chosen ? chosen.to : null;
      const outside = opts.email && opts.emailDomains && opts.emailDomains.length > 0 && recipient
        && !emailDomainAllowed(recipient, opts.emailDomains);
      if (outside) {
        const line = `scanx: report not emailed: ${recipient} is outside the allowed email domains (queue.allowedEmailDomains)`;
        stderr.push(line);
        email = { outcome: `not sent (${recipient} is outside the allowed email domains)`, stderr: [line] };
        if (opts.requireEmail) finalExit = 2;
      } else if (opts.email) {
        const plan = newOnlyPlan(opts.emailMode ?? config.email.mode, final.findings, after?.status);
        if (plan.note) stderr.push(plan.note);
        email = { outcome: `not sent (${plan.reason ?? "nothing to send"})`, stderr: plan.note ? [plan.note] : [] };
        // Nothing new is a deliberate skip, never a --require-email failure.
        if (plan.send) {
          opts.signal?.throwIfAborted();
          const sent = await emailReport({
            report: final, meta, committerEmail, authorEmail, ...(opts.emailTo ? { explicitTo: opts.emailTo } : {}),
            skipRecipients: config.email.skipRecipients, timeoutMs: config.email.timeoutMs, env: opts.env ?? process.env,
            pdf, filename: opts.output ? basename(opts.output) : reportFilename(meta.project), json: new JsonReporter().format(final),
            ...(plan.newFindings ? { newFindings: plan.newFindings } : {}),
          });
          stderr.push(...sent.stderr);
          email = { outcome: sent.outcome, stderr: [...email.stderr, ...sent.stderr] };
          if (sent.failed && opts.requireEmail) finalExit = 2;
        }
      }
    } else {
      output = formatReport(final, opts.format, after);
    }
    if (opts.scanIdFile && after?.scanId !== undefined) writeFileSync(opts.scanIdFile, String(after.scanId), "utf8");
    return {
      exitCode: finalExit, output, stderr, ...(after?.scanId !== undefined ? { scanId: after.scanId } : {}), ...(email ? { email } : {}),
    };
  } catch (err) {
    return fatal(opts.format, err);
  }
}

/**
 * email.mode: `always` mails every scan; `new-only` mails only a scan with a
 * finding the previous recorded scan of its branch lacked (the first scan of
 * a branch: every finding is new), listing those. Without that comparison
 * (history off / unreachable / --no-record) new-only cannot tell, so it mails
 * the full report and says so.
 */
export function newOnlyPlan(
  mode: EmailMode, findings: Finding[], status: PdfStatus | undefined,
): { send: boolean; newFindings?: Finding[]; note?: string; reason?: string } {
  if (mode === "always") return { send: true };
  if (!status) {
    return { send: true, note: "scanx: email.mode new-only: scan history unavailable, emailing the full report (cannot tell what is new)" };
  }
  const fresh = new Set(status.newFingerprints);
  const newFindings = status.previousScanId === null ? findings : findings.filter((f) => fresh.has(f.fingerprint));
  if (newFindings.length > 0) return { send: true, newFindings };
  const reason = status.previousScanId === null
    ? "no findings in the first recorded scan of this branch"
    : `no new findings since scan #${status.previousScanId}`;
  return { send: false, note: `scanx: report not emailed: ${reason}`, reason };
}

/** The PDF cover's project / branch / commit — read from git, no database needed. */
async function pdfMeta(opts: ScanOptions, config: ScanxConfig, scannedAt: Date) {
  const project = opts.historyOverride ? opts.historyOverride.project : config.history.project;
  const id = await resolveIdentity(opts.rootDir, project ? { project } : {}, opts.branch);
  return { committerEmail: id.committerEmail, authorEmail: id.authorEmail, meta: {
    project: id.projectKey,
    ...(id.branch ? { branch: id.branch } : {}),
    ...(id.commitSha ? { commit: id.commitSha } : {}),
    ...(id.committerEmail ?? id.committerName ? { committer: (id.committerEmail ?? id.committerName)! } : {}),
    scannedAt,
    scanxVersion: CLI_VERSION,
    readLine: sourceLineReader(opts.rootDir),
  } };
}

const EMPTY_RULES: LoadedRules = { rules: [], extraSources: new Map() };

/**
 * Rule discovery (globbing the built-in pack + a repo's `.scanx/rules/**`,
 * reading and parsing every match) only matters to the `sast` analyzer. A
 * secrets-only run must not pay for that work, and — since discovery reads
 * from the filesystem and install layout — must not be exposed to a failure
 * mode it can never actually hit.
 */
async function loadRulesIfNeeded(
  rootDir: string, requested: AnalyzerName[], warn: (m: string) => void,
): Promise<LoadedRules> {
  return requested.includes("sast") ? loadDiscoveredRules(rootDir, warn) : EMPTY_RULES;
}

/** JSON with object keys sorted at every level, so equal content always serializes identically. */
function stableJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
  if (v !== null && typeof v === "object") {
    return `{${Object.keys(v).sort().filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${stableJson((v as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

/**
 * The recorded scan's rules fingerprint: sha256 over every loaded rule's
 * content (stable JSON, rules sorted by id), so editing a rule changes it —
 * not only adding or removing one. Null when no rules were loaded.
 */
export function rulesHash(rules: Rule[]): string | null {
  if (rules.length === 0) return null;
  const sorted = [...rules].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return createHash("sha256").update(sorted.map(stableJson).join("\n")).digest("hex");
}

/**
 * The scanned repo's config with the worker's history connection: every
 * connection key comes from the override (an unset one stays unset), so the
 * repo's own dbUrl / host / port / database / schema never apply.
 */
function withHistoryOverride(config: ScanxConfig, o: ScanOptions["historyOverride"]): ScanxConfig {
  if (!o) return config;
  const { dbUrl: _u, host: _h, port: _p, database: _d, project: _pr, repoId: _r, mainBranch: _m, ...rest } = config.history;
  return { ...config, history: { ...rest, ...o } };
}

export async function runScan(opts: ScanOptions): Promise<ScanResult> {
  let resolved: { analyzers: Analyzer[]; notes: string[] };
  let hooks: ScanHooks = {};
  try {
    assertOutput(opts);
    assertScanRoot(opts.rootDir);
    // Config is read here only to learn which analyzers were requested, the
    // sast tunables, and (below) the ai block; runScanWith re-reads it so
    // that it remains usable standalone with no pre-loaded state.
    const { config } = loadScanConfig(opts.rootDir, opts.configFile);
    if (opts.ai) config.ai.enabled = true;
    if (opts.aiOverride) config.ai = { ...opts.aiOverride };
    const requested = opts.analyzers ?? defaultAnalyzers(config);
    const lintWarnings: string[] = [];
    const loaded = await loadRulesIfNeeded(opts.rootDir, requested, (m) => lintWarnings.push(m));
    resolved = resolveAnalyzers(requested, loaded, config.sast);
    resolved.notes.push(...lintWarnings);
    // `process.env` is read exactly once, here — the only place in the CLI
    // that touches it for AI triage and scan history; everywhere else takes an
    // explicit env record (tests pass fakes, never real credentials).
    const env = opts.env ?? process.env;
    const t = await createTriageTransform(config, opts.rootDir, env);
    if (t.warning) resolved.notes.push(t.warning);
    if (t.transform) hooks.transformFindings = t.transform;
    const rulesHashValue = rulesHash(loaded.rules);
    // A database triage could not reach is not waited on a second time by the history hook.
    let unreachable: unknown;
    let identity: ScanIdentity | undefined;
    hooks.triage = async (findings) => {
      const t = await applyTriage({
        findings, rootDir: opts.rootDir, config: withHistoryOverride(config, opts.historyOverride), env,
        ...(opts.branch !== undefined ? { branch: opts.branch } : {}),
      });
      unreachable = t.unreachable;
      identity = t.identity;
      return t;
    };
    hooks.afterReport = (report, ctx) => afterScan({
      report, rootDir: opts.rootDir,
      ...(unreachable !== undefined ? { unreachable } : {}),
      ...(identity !== undefined ? { identity } : {}),
      config: withHistoryOverride(ctx.config, opts.historyOverride),
      env,
      opts: {
        record: opts.record ?? true, requireHistory: !!opts.requireHistory, failOnNew: !!opts.failOnNew,
        status: opts.format === "pdf" || !!opts.email,
        ...(opts.branch !== undefined ? { branch: opts.branch } : {}),
      },
      meta: { startedAt: ctx.startedAt, finishedAt: ctx.finishedAt, scanxVersion: CLI_VERSION, rulesHash: rulesHashValue, analyzers: requested },
    });
  } catch (err) {
    return fatal(opts.format, err);
  }
  return runScanWith(resolved.analyzers, opts, resolved.notes, hooks);
}

export async function createBaseline(
  rootDir: string, o: { configFile?: string } = {},
): Promise<{ count: number; path: string; warnings: string[] }> {
  assertScanRoot(rootDir);
  const opts: ScanOptions = { rootDir, ...(o.configFile !== undefined ? { configFile: o.configFile } : {}) };
  // Read here only for the requested analyzers and the sast tunables;
  // `collect` below re-reads it, same as `runScan` does.
  let pre: ReturnType<typeof loadScanConfig>;
  try {
    pre = loadScanConfig(rootDir, o.configFile);
  } catch (err) {
    // A missing / invalid --config file is a usage error, like a bad target.
    if (o.configFile === undefined) throw err;
    throw new ScanTargetError((err as Error).message);
  }
  const { config: preConfig, notes } = pre;
  const requested = defaultAnalyzers(preConfig);
  const lintWarnings: string[] = [];
  const loaded = await loadRulesIfNeeded(rootDir, requested, (m) => lintWarnings.push(m));
  const { analyzers } = resolveAnalyzers(requested, loaded, preConfig.sast);
  const { config, outcome } = await collect(analyzers, opts, lintWarnings);
  const piped = processFindings(outcome.findings, { config, baseline: new Set() });
  const path = join(rootDir, ".scanx-baseline.json");
  writeBaseline(path, piped.findings);
  return {
    count: new Set(piped.findings.map((f) => f.fingerprint)).size,
    path,
    warnings: [...notes, ...outcome.summary.warnings],
  };
}
