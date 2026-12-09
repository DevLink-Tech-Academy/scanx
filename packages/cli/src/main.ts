#!/usr/bin/env node
import { writeFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { Command } from "commander";
import { defaultConfigYaml, isSeverity, SEVERITY_ORDER, type AnalyzerName, type Severity } from "@scanx-sec/core";
import { runScan, createBaseline, formatFatal, ScanTargetError, AVAILABLE_ANALYZERS } from "./scan.js";
import { runRulesList, runRulesLint, runRulesTest } from "./rules-cmd.js";
import { runScaUpdate } from "./commands/sca-update.js";
import { runHistory, type HistoryCommand } from "./commands/history.js";
import { runQueue, type QueueCommand } from "./commands/queue.js";
import { runTriage, type TriageArgs, type TriageCommand } from "./commands/triage.js";
import { runDigestCli } from "./commands/digest.js";
import { runWorkerCli } from "./commands/worker.js";
import { execProgram, runService, type ServicePlatform } from "./queue/service.js";
import { AnswersPrompter, TtyPrompter, type Prompter } from "./setup/prompt.js";
import { runSetup, runSetupCheck, type SetupDeps } from "./setup/wizard.js";
import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Prints a report, or with `--output <file>` and `--format json|sarif` writes
 * it to that file and prints where (`--format pdf` writes its own file). A
 * `.pdf` name is left alone: with `--email` it names the PDF attachment.
 * Returns false when the file could not be written (the caller exits 2).
 */
function deliverReport(report: string, format: unknown, output: unknown): boolean {
  if (typeof output !== "string" || output === "" || (format !== "json" && format !== "sarif") || /.pdf$/i.test(output)) {
    console.log(report);
    return true;
  }
  const file = resolve(output);
  try {
    writeFileSync(file, `${report}
`);
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    console.error(`scanx: cannot write ${format} report to ${file}: ${e.code ?? e.message}`);
    return false;
  }
  console.log(`scanx: ${format} report written to ${file}`);
  return true;
}

const program = new Command("scanx").description("scanx application security scanner").version("0.1.1");

program.command("scan [path]")
  .description("Scan a directory and gate on findings")
  .option("--fail-on <severity>", "critical|high|medium|low|info", "")
  // Derived from the registry so the help text can never claim an analyzer this build lacks.
  .option("--analyzers <list>", `comma-separated: ${AVAILABLE_ANALYZERS.join(", ")}`)
  .option("--format <format>", "console|json|sarif|pdf", "console")
  .option("--output <file>", "file to write the report to (json, sarif, pdf; required for --format pdf)")
  .option("--email", "email the PDF report to the scanned commit's committer, or its author if the committer is a no-reply address (SMTP from SCANX_SMTP_* env)")
  .option("--email-to <address>", "email the PDF report to this address instead (implies --email)")
  .option("--require-email", "exit 2 when the report cannot be emailed")
  .option("--strict", "treat scanner degradation as failure (exit 2)")
  .option("--ai", "enable AI-assisted triage for this run (see scanx.yaml's ai: block)")
  .option("--no-record", "do not record this scan in the scan history database")
  .option("--require-history", "exit 2 when the scan cannot be recorded (for CI)")
  .option("--fail-on-new", "fail on findings absent from the latest recorded main-branch scan")
  .option("--branch <name>", "branch to record this scan under (overrides git; for detached CI checkouts)")
  .option("--scan-id-file <file>", "write the recorded scan's id to this file (for `scanx history export <id>` in CI)")
  .option("--config <file>", "central config file to use instead of the repo's scanx.yaml (the repo may then only add exclude entries)")
  .action(async (path: string | undefined, opts) => {
    const failOn: string | undefined = opts.failOn || undefined;
    if (failOn !== undefined && !isSeverity(failOn)) {
      const message = `invalid --fail-on value '${failOn}': expected one of ` +
        `${SEVERITY_ORDER.join(", ")} (lowercase only)`;
      console.error(formatFatal(message, opts.format));
      process.exitCode = 2;
      return;
    }
    const r = await runScan({
      rootDir: resolve(path ?? "."),
      failOn: failOn as Severity | undefined,
      analyzers: opts.analyzers ? (opts.analyzers.split(",") as AnalyzerName[]) : undefined,
      format: opts.format,
      ...(opts.output ? { output: resolve(String(opts.output)) } : {}),
      email: !!opts.email || !!opts.emailTo,
      ...(opts.emailTo ? { emailTo: String(opts.emailTo) } : {}),
      requireEmail: !!opts.requireEmail,
      strict: !!opts.strict,
      ai: !!opts.ai,
      record: opts.record !== false,
      requireHistory: !!opts.requireHistory,
      failOnNew: !!opts.failOnNew,
      ...(opts.branch ? { branch: String(opts.branch) } : {}),
      ...(opts.scanIdFile ? { scanIdFile: resolve(String(opts.scanIdFile)) } : {}),
      ...(opts.config ? { configFile: resolve(String(opts.config)) } : {}),
    });
    for (const line of r.stderr) console.error(line);
    const delivered = deliverReport(r.output, opts.format, opts.output);
    // Not process.exit(): that can truncate the report still buffered on stdout.
    process.exitCode = delivered ? r.exitCode : 2;
  });

const baseline = program.command("baseline").description("Manage the findings baseline");
baseline.command("create [path]")
  .description("Accept all current findings into .scanx-baseline.json")
  .option("--config <file>", "central config file to use instead of the repo's scanx.yaml (the repo may then only add exclude entries)")
  .action(async (path: string | undefined, opts: { config?: string }) => {
    let r: Awaited<ReturnType<typeof createBaseline>>;
    try {
      r = await createBaseline(resolve(path ?? "."), opts.config ? { configFile: resolve(String(opts.config)) } : {});
    } catch (err) {
      // A bad target (or --config file) is a usage error: one line, exit 2, no stack.
      if (!(err instanceof ScanTargetError)) throw err;
      console.error(formatFatal(`scanner error: ${err.message}`, "console"));
      process.exitCode = 2;
      return;
    }
    for (const w of r.warnings) console.log(`warning: ${w}`);
    console.log(`scanx: baseline written to ${r.path} (${r.count} fingerprints)`);
  });

const config = program.command("config").description("Manage scanx configuration");
config.command("init [path]")
  .description("Write a starter scanx.yaml")
  .action((path: string | undefined) => {
    const target = join(resolve(path ?? "."), "scanx.yaml");
    if (existsSync(target)) {
      console.error("scanx: scanx.yaml already exists");
      process.exitCode = 2;
      return;
    }
    writeFileSync(target, defaultConfigYaml(), "utf8");
    console.log(`scanx: wrote ${target}`);
  });

const sca = program.command("sca").description("Dependency vulnerability scanning (offline OSV advisories)");
sca.command("update [path]")
  .description("Download / refresh the OSV advisory database at sca.dbPath (the only command that uses the network)")
  .option("--ecosystems <list>", "comma-separated subset: npm, PyPI, Go, Packagist, Maven, NuGet")
  .action(async (path: string | undefined, opts) => {
    const r = await runScaUpdate(resolve(path ?? "."), { ecosystems: opts.ecosystems });
    console.log(r.output);
    process.exitCode = r.exitCode;
  });

const rules = program.command("rules").description("Inspect and validate scanx rule packs");
rules.command("list [path]")
  .description("List discovered rules (built-in pack + repo .scanx/rules/**)")
  .action(async (path: string | undefined) => {
    const r = await runRulesList(resolve(path ?? "."));
    console.log(r.output);
    process.exitCode = r.exitCode;
  });
rules.command("lint [path]")
  .description("Validate discovered rule packs and report lint errors")
  .action(async (path: string | undefined) => {
    const r = await runRulesLint(resolve(path ?? "."));
    console.log(r.output);
    process.exitCode = r.exitCode;
  });
rules.command("test [path]")
  .description("Check rule-fixture expect-finding annotations against the discovered rules")
  .action(async (path: string | undefined) => {
    const r = await runRulesTest(resolve(path ?? "."));
    console.log(r.output);
    process.exitCode = r.exitCode;
  });

/** A count option's text as a number — NaN unless it is all digits (runHistory rejects NaN as a usage error). */
const count = (v: unknown) => (/^\d+$/.test(String(v).trim()) ? Number(String(v).trim()) : Number.NaN);
const history = program.command("history")
  .description("Recorded scan history (a built-in database by default; SCANX_DB_URL for a PostgreSQL server)");
const historyCmd = (name: HistoryCommand, args: string, description: string, extra: (c: Command) => Command = (c) => c) =>
  extra(history.command(`${name}${args ? ` ${args}` : ""}`).description(description))
    .option("--project <key>", "project key (default: normalised git remote, else the folder name)")
    .option("--path <dir>", "directory whose project to use", ".")
    .option("--format <format>", "console|json" + (name === "export" ? "|sarif|pdf" : ""), name === "export" ? "json" : "console")
    .action(async (...params: unknown[]) => {
      const cmd = params[params.length - 1] as Command;
      const positional = cmd.args;
      const o = cmd.opts();
      const r = await runHistory(name, {
        rootDir: resolve(o.path ?? "."),
        format: o.format,
        ...(o.output ? { output: resolve(String(o.output)) } : {}),
        ...(o.email || o.emailTo ? { email: true } : {}),
        ...(o.emailTo ? { emailTo: String(o.emailTo) } : {}),
        ...(o.requireEmail ? { requireEmail: true } : {}),
        ...(positional[0] !== undefined ? { ref: positional[0] } : {}),
        ...(positional[1] !== undefined ? { ref2: positional[1] } : {}),
        ...(o.project ? { project: o.project } : {}),
        ...(o.branch ? { branch: o.branch } : {}),
        ...(o.limit !== undefined ? { limit: count(o.limit) } : {}),
        ...(o.last !== undefined ? { last: count(o.last) } : {}),
        ...(o.by ? { by: o.by } : {}),
        ...(o.state ? { state: o.state } : {}),
        ...(o.committer ? { committer: o.committer } : {}),
      }, process.env);
      for (const line of r.stderr ?? []) console.error(line);
      if (r.exitCode !== 0) console.error(r.output);
      else if (!deliverReport(r.output, o.format, name === "export" ? o.output : undefined)) { process.exitCode = 2; return; }
      process.exitCode = r.exitCode;
    });
historyCmd("list", "", "recent scans with new / fixed counts", (c) => c
  .option("--branch <name>", "only this branch").option("--limit <n>", "how many scans", "20")
  .option("--committer <text>", "only scans whose committer name or email contains this"));
historyCmd("show", "<scan>", "one scan's summary and findings (<scan>: id, latest, latest:<branch>)");
historyCmd("diff", "<a> [b]", "new / fixed findings between two scans (b defaults to the scan before a)");
historyCmd("trend", "", "findings per scan over time", (c) => c
  .option("--branch <name>", "branch (default: the main branch)").option("--last <n>", "how many scans", "20")
  .option("--by <what>", "severity|rule|analyzer", "severity"));
historyCmd("issues", "", "distinct issues with first / last seen", (c) => c.option("--state <state>", "open|fixed|all", "open"));
historyCmd("export", "<scan>", "the scan's report exactly as `scanx scan` printed it (pdf needs --output)", (c) => c
  .option("--output <file>", "file to write the report to (json, sarif, pdf; required for --format pdf)")
  .option("--email", "email the PDF report to the scan's committer (SMTP from SCANX_SMTP_* env)")
  .option("--email-to <address>", "email the PDF report to this address instead (implies --email)")
  .option("--require-email", "exit 2 when the report cannot be emailed"));
historyCmd("migrate", "", "create or upgrade the scan history tables");

// --- triage decisions (false positive / accepted risk), stored in scan history ---
const triage = program.command("triage")
  .description("False-positive / accepted-risk decisions; active ones are removed from scans, gates and emails");
const triageCmd = (name: TriageCommand, args: string, description: string, extra: (c: Command) => Command = (c) => c) =>
  extra(triage.command(`${name}${args ? ` ${args}` : ""}`).description(description))
    .option("--project <key>", "project key (default: normalised git remote, else the folder name)")
    .option("--path <dir>", "directory whose scanx.yaml and project to use", ".")
    .option("--format <format>", "console|json", "console")
    .action(async (...params: unknown[]) => {
      const cmd = params[params.length - 1] as Command;
      const positional = cmd.args;
      const o = cmd.opts();
      const r = await runTriage(name, {
        rootDir: resolve(o.path ?? "."),
        format: o.format,
        ...(o.project ? { project: String(o.project) } : {}),
        ...(name === "set" && positional[0] !== undefined ? { fingerprint: positional[0] } : {}),
        ...((name === "approve" || name === "revoke") && positional[0] !== undefined ? { id: count(positional[0]) } : {}),
        ...(o.state ? { state: String(o.state) as TriageArgs["state"] } : {}),
        ...(o.reason !== undefined ? { reason: String(o.reason) } : {}),
        ...(o.expires ? { expires: String(o.expires) } : {}),
        ...(o.by !== undefined ? { by: String(o.by) } : {}),
        ...(o.status ? { status: String(o.status) } : {}),
      }, process.env);
      if (r.exitCode === 0) console.log(r.output);
      else console.error(r.output);
      process.exitCode = r.exitCode;
    });
triageCmd("list", "", "the project's decisions", (c) => c.option("--status <status>", "active|pending_approval|revoked|expired"));
triageCmd("set", "<fingerprint>", "decide on a finding (critical findings wait for a second person's approval)", (c) => c
  .requiredOption("--state <state>", "false-positive|accepted-risk")
  .option("--reason <text>", "why (at least 10 characters)")
  .option("--expires <date>", "accepted-risk only: YYYY-MM-DD, at most triage.maxAcceptDays ahead")
  .option("--by <name>", "who decides"));
triageCmd("approve", "<id>", "approve a pending (critical) decision; must be a different person", (c) => c.option("--by <name>", "who approves"));
triageCmd("revoke", "<id>", "end a decision (the record is kept)", (c) => c
  .option("--reason <text>", "why (at least 10 characters)").option("--by <name>", "who revokes"));

program.command("digest")
  .description("Email each committer ONE digest of their open findings across projects (the worker sends it weekly; this is for cron)")
  .option("--path <dir>", "directory whose scanx.yaml (history, email, queue.allowedEmailDomains) to use", ".")
  .option("--since <age>", "only findings in scans from this long ago (7d, 36h, 90m)", "7d")
  .option("--dry-run", "print the digests; send nothing")
  .option("--to <address>", "only this person's digest")
  .action(async (o) => {
    const r = await runDigestCli({
      rootDir: resolve(o.path ?? "."), since: String(o.since), dryRun: !!o.dryRun, ...(o.to ? { to: String(o.to) } : {}),
    }, process.env);
    if (r.exitCode === 0) console.log(r.output);
    else console.error(r.output);
    process.exitCode = r.exitCode;
  });

// --- organisation scanning: scan queue ---
const queue = program.command("queue")
  .description("Scan requests for the scanx worker (stored in the scan history database; see queue.allowedRepos)");
const queueCmd = (name: QueueCommand, args: string, description: string, extra: (c: Command) => Command = (c) => c) =>
  extra(queue.command(`${name}${args ? ` ${args}` : ""}`).description(description))
    .option("--path <dir>", "directory whose scanx.yaml (history and queue blocks) to use", ".")
    .option("--format <format>", "console|json", "console")
    .action(async (...params: unknown[]) => {
      const cmd = params[params.length - 1] as Command;
      const positional = cmd.args;
      const o = cmd.opts();
      const r = await runQueue(name, {
        rootDir: resolve(o.path ?? "."),
        format: o.format,
        ...(name === "submit" && positional[0] !== undefined ? { repoUrl: positional[0] } : {}),
        ...(name !== "submit" && positional[0] !== undefined ? { id: count(positional[0]) } : {}),
        ...(o.ref ? { ref: String(o.ref) } : {}),
        ...(o.emailTo ? { emailTo: String(o.emailTo) } : {}),
        ...(o.analyzers ? { analyzers: String(o.analyzers).split(",").map((s) => s.trim()).filter(Boolean) } : {}),
        ...(o.failOn ? { failOn: String(o.failOn) } : {}),
        ...(o.priority !== undefined ? { priority: /^-?\d+$/.test(String(o.priority).trim()) ? Number(o.priority) : Number.NaN } : {}),
        ...(o.requestedBy ? { requestedBy: String(o.requestedBy) } : {}),
        ...(o.status ? { status: String(o.status) } : {}),
        ...(o.limit !== undefined ? { limit: count(o.limit) } : {}),
      }, process.env);
      if (r.exitCode === 0) console.log(r.output);
      else console.error(r.output);
      process.exitCode = r.exitCode;
    });
queueCmd("submit", "<repo-url>", "queue a scan of an allowlisted https repository", (c) => c
  .option("--ref <ref>", "branch, tag or commit (default: the default branch)")
  .option("--email-to <address>", "email the report here (default: the scanned commit's committer)")
  .option("--analyzers <list>", `comma-separated: ${AVAILABLE_ANALYZERS.join(", ")}`)
  .option("--fail-on <severity>", SEVERITY_ORDER.join("|"))
  .option("--priority <n>", "higher runs first", "0")
  .option("--requested-by <name>", "who asked (default: the OS user)"));
queueCmd("list", "", "recent scan requests", (c) => c
  .option("--status <status>", "queued|running|done|failed|cancelled").option("--limit <n>", "how many requests", "20"));
queueCmd("show", "<id>", "one request, with its error if it failed");
queueCmd("cancel", "<id>", "cancel a queued request (a running one finishes)");
queueCmd("retry", "<id>", "queue a failed request again");

program.command("worker")
  .description("Run queued scans (clone, scan, record, email); secrets from the environment or --env-file")
  .option("--path <dir>", "directory whose scanx.yaml (queue and history blocks) to use", ".")
  .option("--once", "process at most one queued request, then exit")
  .option("--concurrency <n>", "jobs at once (default: queue.concurrency)")
  .option("--env-file <file>", "KEY=VALUE secrets file (variables already set in the environment win)")
  .option("--listen <port>", "also serve the GitHub / Azure DevOps push webhooks on this port (default: queue.listenPort)")
  .action(async (o) => {
    process.exitCode = await runWorkerCli({
      rootDir: resolve(o.path ?? "."),
      once: !!o.once,
      ...(o.concurrency !== undefined ? { concurrency: count(o.concurrency) } : {}),
      ...(o.envFile ? { envFile: String(o.envFile) } : {}),
      ...(o.listen !== undefined ? { listen: count(o.listen) } : {}),
    }, process.env, {
      log: (line) => console.log(line),
      onStop: (stop) => { process.once("SIGINT", stop); process.once("SIGTERM", stop); },
    });
  });

const serviceCmd = program.command("service")
  .description("Install / control `scanx worker` as a Windows (WinSW), systemd or Docker service");
for (const name of ["install", "uninstall", "start", "stop", "status"] as const) {
  const c = serviceCmd.command(name)
    .description(name === "install" ? "write the service files and register the service" : `${name} the worker service`)
    .requiredOption("--platform <platform>", "windows|systemd|docker")
    .option("--name <name>", "service name", "scanx-worker")
    .option("--workdir <dir>", "the worker's directory (its scanx.yaml; default: current directory)", ".")
    .option("--out <dir>", "where the service files are (windows: <workdir>/service, systemd: /etc/systemd/system)");
  if (name === "install") {
    c.option("--env-file <file>", "secrets file the service reads (restrict it to the service account)")
      .option("--concurrency <n>", "jobs at once")
      .option("--listen <port>", "also serve the push webhooks on this port")
      .option("--winsw <path>", "windows: the WinSW executable to use")
      .option("--user <account>", "the service account (systemd default: scanx)")
      .option("--dry-run", "only write the files into --out (or print them); run nothing");
  }
  c.action(async (o) => {
    const platform = String(o.platform);
    if (!["windows", "systemd", "docker"].includes(platform)) {
      console.error(`scanx service: --platform must be windows, systemd or docker (got '${platform}')`);
      process.exitCode = 1;
      return;
    }
    const mainJs = fileURLToPath(import.meta.url);
    const r = await runService(name, {
      platform: platform as ServicePlatform,
      name: String(o.name),
      workdir: String(o.workdir),
      dryRun: !!o.dryRun,
      ...(o.out ? { out: String(o.out) } : {}),
      ...(o.envFile ? { envFile: String(o.envFile) } : {}),
      ...(o.concurrency !== undefined ? { concurrency: count(o.concurrency) } : {}),
      ...(o.listen !== undefined ? { listen: count(o.listen) } : {}),
      ...(o.winsw ? { winsw: String(o.winsw) } : {}),
      ...(o.user ? { user: String(o.user) } : {}),
    }, {
      hostPlatform: process.platform, nodePath: process.execPath, mainJs, repoRoot: resolve(dirname(mainJs), "..", "..", ".."),
      exec: execProgram,
    });
    if (r.exitCode === 0) console.log(r.output);
    else console.error(r.output);
    process.exitCode = r.exitCode;
  });
}

program.command("setup")
  .description("Set up this scan server step by step: scanx.yaml, the worker's secrets file, database roles, the service, live checks")
  .option("--check", "only run the checks against the existing files (exit 1 if any fails)")
  .option("--answers <file>", "answer from a JSON file instead of asking (same keys as the questions; secrets may come from env vars)")
  .option("--yes", "do not ask to confirm the summary")
  .option("--platform <platform>", "--check: systemd|windows|docker (default: this machine's)")
  .option("--path <dir>", "--check: the worker directory (its scanx.yaml; default: the platform's)")
  .option("--env-file <file>", "--check: the secrets file (default: the platform's)")
  .option("--name <name>", "--check: the service name", "scanx-worker")
  .option("--out <dir>", "--check: where the service files are, when not the platform default")
  .option("--repo <url>", "--check: a repository URL to test git read access with")
  .action(async (o) => {
    const mainJs = fileURLToPath(import.meta.url);
    const out = (line: string) => console.log(line);
    let prompter: Prompter;
    if (o.answers) {
      let answers: unknown;
      try {
        answers = JSON.parse(readFileSync(resolve(String(o.answers)), "utf8"));
      } catch (err) {
        console.error(`scanx setup: cannot read ${o.answers}: ${(err as Error).message}`);
        process.exitCode = 2;
        return;
      }
      if (!answers || typeof answers !== "object" || Array.isArray(answers)) {
        console.error(`scanx setup: ${o.answers} must hold a JSON object`);
        process.exitCode = 2;
        return;
      }
      prompter = new AnswersPrompter(answers as Record<string, unknown>, process.env, out);
    } else if (o.check) {
      prompter = new AnswersPrompter({}, process.env, out);
    } else if (!process.stdin.isTTY) {
      // Without a terminal the typed secrets could not be hidden (the terminal would echo them).
      console.error("scanx setup: needs an interactive terminal (ssh -t / a console), or use --answers <file.json>");
      process.exitCode = 2;
      return;
    } else {
      prompter = new TtyPrompter(process.stdin, process.stdout);
    }
    const deps: SetupDeps = {
      prompter, env: process.env, hostPlatform: process.platform, isRoot: process.getuid?.() === 0, cwd: process.cwd(), exec: execProgram,
      service: { nodePath: process.execPath, mainJs, repoRoot: resolve(dirname(mainJs), "..", "..", "..") },
    };
    if (o.check) {
      if (o.platform !== undefined && !["windows", "systemd", "docker"].includes(String(o.platform))) {
        console.error(`scanx setup: --platform must be windows, systemd or docker (got '${o.platform}')`);
        process.exitCode = 2;
        return;
      }
      process.exitCode = await runSetupCheck({
        ...(o.platform ? { platform: String(o.platform) as ServicePlatform } : {}),
        ...(o.path ? { installDir: String(o.path) } : {}), ...(o.envFile ? { envFile: String(o.envFile) } : {}),
        name: String(o.name), ...(o.out ? { out: String(o.out) } : {}), ...(o.repo ? { repo: String(o.repo) } : {}),
      }, deps);
      return;
    }
    process.exitCode = await runSetup({ yes: !!o.yes }, deps);
  });

program.parseAsync().catch((err) => { console.error(`scanx: ${err}`); process.exitCode = 2; });
