import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { errorMessage, loadConfig } from "@scanx-sec/core";
import { closeDb, describeUrl, maskUrl, openDb, schemaVersion, SCHEMA_VERSION } from "@scanx-sec/history";
import { maskSecret, resolveMailSettings, sendMail, verifyMail } from "../email.js";
import { GitWorkspace, type GitExec } from "../queue/git-workspace.js";
import { gitTokenValues, maskSecrets } from "../queue/repo-url.js";
import type { ServicePlatform } from "../queue/service.js";
import type { Exec } from "./files.js";

/** One line of the setup check table. */
export interface CheckResult { name: string; status: "ok" | "failed" | "skipped"; detail: string }

const ok = (name: string, detail: string): CheckResult => ({ name, status: "ok", detail });
const failed = (name: string, detail: string): CheckResult => ({ name, status: "failed", detail });
const message = (err: unknown) => errorMessage(err).split(/\r?\n/).map((l) => l.trim()).filter(Boolean).join(" ");

/** The worker's database login: it connects and sees the scanx schema at the version this scanx needs. */
export async function checkDb(url: string, schema: string, timeoutMs: number): Promise<CheckResult> {
  const where = describeUrl(url);
  let db;
  try {
    db = openDb({ connection: { connectionString: url }, schema, connectTimeoutMs: timeoutMs });
  } catch (err) {
    return failed("database", maskUrl(message(err)));
  }
  try {
    const v = await schemaVersion(db);
    if (v < SCHEMA_VERSION) {
      return failed("database", `${where}: schema ${schema} is at v${v}, this scanx needs v${SCHEMA_VERSION} (run scanx history migrate as the owner)`);
    }
    await db.pool.query(`SELECT count(*) FROM ${db.schema}.scan_requests`);
    return ok("database", `${where}, schema ${schema} v${v}`);
  } catch (err) {
    return failed("database", `${where}: ${maskUrl(message(err))}`);
  } finally {
    await closeDb(db).catch(() => {});
  }
}

export interface GitCheckOptions {
  timeoutMs: number;
  /** Tests only: fetch from a local bare repo instead (as GitWorkspace's own option). */
  remoteOverride?: (url: string) => string;
  exec?: GitExec;
}

/** `git ls-remote` of a repository the worker should reach, with the worker's token handling. */
export async function checkGit(repoUrl: string, env: Record<string, string | undefined>, o: GitCheckOptions): Promise<CheckResult> {
  const workDir = mkdtempSync(join(tmpdir(), "scanx-setup-git-"));
  try {
    const ws = new GitWorkspace({
      workDir, env, timeoutMs: o.timeoutMs,
      ...(o.remoteOverride ? { remoteOverride: o.remoteOverride } : {}), ...(o.exec ? { exec: o.exec } : {}),
    });
    const n = await ws.lsRemote(repoUrl);
    return ok("git", `${repoUrl}: ${n} branch${n === 1 ? "" : "es"}`);
  } catch (err) {
    return failed("git", maskSecrets(message(err), gitTokenValues(env)));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

/** Connect, TLS and login to the SMTP relay (SCANX_SMTP_* from `env`), sending nothing. */
export async function checkSmtp(env: Record<string, string | undefined>, timeoutMs: number): Promise<CheckResult> {
  const r = resolveMailSettings(env);
  if ("error" in r) return failed("smtp", r.error);
  const s = r.settings;
  try {
    await verifyMail(s, timeoutMs);
    return ok("smtp", `${s.host}:${s.port} ${s.requireTls ? "TLS" : "no TLS"}${s.user ? `, login ${s.user}` : ""}`);
  } catch (err) {
    return failed("smtp", `${s.host}:${s.port}: ${maskSecret(message(err), s.password)}`);
  }
}

export async function sendTestMail(env: Record<string, string | undefined>, to: string, timeoutMs: number): Promise<CheckResult> {
  const r = resolveMailSettings(env);
  if ("error" in r) return failed("test email", r.error);
  try {
    await sendMail(r.settings, {
      to, subject: "scanx setup: test email",
      text: "This is a test email from `scanx setup`. The scan server can send reports.\n", attachments: [],
    }, timeoutMs);
    return ok("test email", `sent to ${to}`);
  } catch (err) {
    return failed("test email", maskSecret(message(err), r.settings.password));
  }
}

/** Is the worker service running? (systemd unit, WinSW service, or the compose `worker` container.) */
export async function checkService(
  s: { platform: ServicePlatform; name: string; workdir: string; out?: string }, exec: Exec,
): Promise<CheckResult> {
  try {
    if (s.platform === "systemd") {
      const out = (await exec("systemctl", ["is-active", s.name])).stdout.trim();
      return out === "active" ? ok("service", `${s.name} is active`) : failed("service", `${s.name} is ${out || "not active"}`);
    }
    if (s.platform === "windows") {
      const exe = join(s.out ?? join(s.workdir, "service"), `${s.name}.exe`);
      const out = (await exec(exe, ["status"])).stdout.trim();
      return /\b(started|active \(running\))/i.test(out) ? ok("service", `${s.name}: ${out}`) : failed("service", `${s.name}: ${out || "not running"}`);
    }
    const dir = s.out ?? s.workdir;
    const out = (await exec("docker", ["compose", "--project-directory", dir, "ps", "--status", "running", "--quiet", "worker"])).stdout.trim();
    return out ? ok("service", "worker container is running") : failed("service", `no running worker container in ${dir}`);
  } catch (err) {
    return failed("service", message(err));
  }
}

/** GET /healthz on the worker's webhook listener (a wildcard listen address is probed on loopback). */
export function checkWebhook(listenHost: string, port: number, timeoutMs: number): Promise<CheckResult> {
  const host = listenHost === "0.0.0.0" ? "127.0.0.1" : listenHost === "::" ? "::1" : listenHost;
  return new Promise((resolve) => {
    const req = request({ host, port, path: "/healthz", method: "GET", timeout: timeoutMs }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c: string) => { body += c; });
      res.on("end", () => {
        let parsed: { ok?: unknown; queued?: unknown } = {};
        try {
          parsed = JSON.parse(body);
        } catch { /* not JSON */ }
        if (res.statusCode === 200 && parsed.ok === true) {
          resolve(ok("webhook", `http://${host}:${port}/healthz ok${typeof parsed.queued === "number" ? `, ${parsed.queued} queued` : ""}`));
        } else {
          resolve(failed("webhook", `http://${host}:${port}/healthz answered ${res.statusCode}`));
        }
      });
    });
    req.on("timeout", () => req.destroy(new Error("timed out")));
    req.on("error", (err) => resolve(failed("webhook", `http://${host}:${port}/healthz: ${message(err)}`)));
    req.end();
  });
}

/** The secrets file exists and (POSIX) nobody but its owner can read it. */
export function checkEnvFile(path: string, platform: NodeJS.Platform): CheckResult {
  if (!existsSync(path)) return failed("env file", `${path} does not exist`);
  if (platform === "win32") return ok("env file", `${path} (check its ACL with: icacls "${path}")`);
  const mode = statSync(path).mode & 0o777;
  return mode & 0o077
    ? failed("env file", `${path} has mode ${mode.toString(8).padStart(4, "0")}; run: chmod 600 ${path}`)
    : ok("env file", `${path} mode ${mode.toString(8).padStart(4, "0")}`);
}

/** scanx.yaml in the worker directory loads and allows at least one repository. */
export function checkConfig(dir: string): CheckResult {
  try {
    const c = loadConfig(dir);
    if (c.queue.allowedRepos.length === 0) return failed("config", `${join(dir, "scanx.yaml")}: queue.allowedRepos is empty (every scan would be refused)`);
    return ok("config", `${join(dir, "scanx.yaml")}: ${c.queue.allowedRepos.length} allowed repo pattern(s)`);
  } catch (err) {
    return failed("config", message(err));
  }
}

export function formatChecks(results: CheckResult[]): string {
  const w = Math.max(...results.map((r) => r.name.length), 5);
  const label = { ok: "ok", failed: "FAILED", skipped: "skipped" } as const;
  return results.map((r) => `  ${r.name.padEnd(w)}  ${label[r.status].padEnd(7)}  ${r.detail}`).join("\n");
}
