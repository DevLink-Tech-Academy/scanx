import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, renameSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { gitTokenValues, maskSecrets, normalizeRepoUrl, repoToken, type NormalizedRepo } from "./repo-url.js";

/** Runs git with an argv (never a shell). Rejects with an Error whose message is git's stderr. */
export type GitExec = (
  args: string[], opts: { cwd?: string; env: Record<string, string | undefined>; timeoutMs: number },
) => Promise<{ stdout: string; stderr: string }>;

/** The git subcommand of an argv (after `-c key=value` / `-C dir` options). */
function subcommand(args: string[]): string {
  let i = 0;
  while (i < args.length && (args[i] === "-c" || args[i] === "-C")) i += 2;
  return args[i] ?? "";
}

export const defaultGitExec: GitExec = (args, o) => new Promise((resolve, reject) => {
  execFile("git", args, {
    ...(o.cwd ? { cwd: o.cwd } : {}), env: o.env as NodeJS.ProcessEnv, timeout: o.timeoutMs, maxBuffer: 64 * 1024 * 1024,
    windowsHide: true,
  }, (err, stdout, stderr) => {
    if (err) {
      const e = err as Error & { killed?: boolean; code?: unknown };
      const why = e.killed ? "timed out" : String(stderr).trim() || e.message;
      reject(new Error(`git ${subcommand(args)} failed: ${why}`));
      return;
    }
    resolve({ stdout: String(stdout), stderr: String(stderr) });
  });
});

export interface Checkout {
  dir: string;
  commit: string;
  /** The branch the commit was checked out for (null for a tag or a commit no branch heads). */
  branch: string | null;
  /** The remote's default branch (the project's main branch in scan history). */
  defaultBranch?: string | null;
  cleanup(): Promise<void>;
}

export interface GitWorkspaceOptions {
  workDir: string;
  /** The environment git runs with; SCANX_* variables are removed before git sees it. */
  env: Record<string, string | undefined>;
  /** Per git command. */
  timeoutMs: number;
  /**
   * Tests only: where to fetch a (normalised, allowlisted) URL from — a local
   * bare repo. A constructor option, never config, so nothing a user submits
   * can reach it.
   */
  remoteOverride?: (url: string) => string;
  exec?: GitExec;
}

const REF = /^[A-Za-z0-9._/+-]+$/;
/** Only full commit ids (SHA-1 / SHA-256): an abbreviation could match an object no branch or tag holds. */
const HEX = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
/** Branches and tags only — never refs/pull/* (unmerged fork commits) or other remote refs. */
const REFSPECS = ["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"];

function validRef(ref: string): boolean {
  return REF.test(ref) && !ref.startsWith("-") && !ref.startsWith("/") && !ref.endsWith("/") && !ref.includes("..")
    && !ref.includes("//") && !ref.endsWith(".lock") && !ref.endsWith(".");
}

/**
 * Repo mirrors (`workDir/mirrors/<host>/<path>.git`, cloned once and fetched
 * after) and one detached worktree per job. The git token goes to git only as
 * an `http.extraHeader` in `GIT_CONFIG_*` environment variables — never in a
 * URL, the argv, a file or an error message.
 */
export class GitWorkspace {
  private readonly exec: GitExec;
  private readonly locks = new Map<string, Promise<unknown>>();
  private readonly secrets: string[];

  constructor(private readonly opts: GitWorkspaceOptions) {
    this.exec = opts.exec ?? defaultGitExec;
    this.secrets = gitTokenValues(opts.env);
  }

  /** Serialises work on one mirror (fetch, worktree add / remove) inside this process. */
  private withLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(key) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    const tail = run.catch(() => {});
    this.locks.set(key, tail);
    void tail.then(() => { if (this.locks.get(key) === tail) this.locks.delete(key); });
    return run;
  }

  /** The environment for a local git command: no scanx secrets, never a prompt. */
  private baseEnv(): Record<string, string | undefined> {
    const env: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(this.opts.env)) if (!k.startsWith("SCANX_")) env[k] = v;
    env.GIT_TERMINAL_PROMPT = "0";
    env.GCM_INTERACTIVE = "never";
    env.GIT_LFS_SKIP_SMUDGE = "1";
    return env;
  }

  /** The environment for a network command: credential helpers off, plus the repository's auth header (see repoToken). */
  private netEnv(repo: NormalizedRepo): Record<string, string | undefined> {
    const env = this.baseEnv();
    const pairs: [string, string][] = [["credential.helper", ""]];
    const token = repoToken(repo, this.opts.env);
    if (repo.host === "github.com" && token) {
      pairs.push(["http.extraHeader", `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`]);
    } else if (repo.host === "dev.azure.com" && token) {
      pairs.push(["http.extraHeader", `Authorization: Basic ${Buffer.from(`:${token}`).toString("base64")}`]);
    }
    const start = /^\d+$/.test(env.GIT_CONFIG_COUNT ?? "") ? Number(env.GIT_CONFIG_COUNT) : 0;
    pairs.forEach(([k, v], i) => {
      env[`GIT_CONFIG_KEY_${start + i}`] = k;
      env[`GIT_CONFIG_VALUE_${start + i}`] = v;
    });
    env.GIT_CONFIG_COUNT = String(start + pairs.length);
    return env;
  }

  /**
   * Options on EVERY git call: a queued repository (or the service account's
   * global config) must not run code or reach elsewhere during fetch / checkout
   * — no LFS smudge / filter process, no hooks, no symlinks, no submodules, no
   * fsmonitor, and (outside tests' local remotes) no file:// transport.
   */
  private hardened(args: string[]): string[] {
    const opts = [
      "filter.lfs.smudge=", "filter.lfs.process=", "filter.lfs.required=false", `core.hooksPath=${this.emptyHooks()}`,
      "core.symlinks=false", "submodule.recurse=false", "core.fsmonitor=false", "credential.helper=",
      ...(this.opts.remoteOverride ? [] : ["protocol.file.allow=never"]),
    ];
    return [...opts.flatMap((o) => ["-c", o]), ...args];
  }

  /** An empty directory used as core.hooksPath. */
  private emptyHooks(): string {
    const dir = join(this.opts.workDir, "empty-hooks");
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
    return dir;
  }

  private async git(args: string[], env: Record<string, string | undefined>, what: string): Promise<string> {
    try {
      return (await this.exec(this.hardened(args), { env, timeoutMs: this.opts.timeoutMs })).stdout.trim();
    } catch (err) {
      throw new Error(maskSecrets(`${what}: ${(err as Error)?.message ?? String(err)}`, this.secrets));
    }
  }

  /** The commit a revision names, or null. */
  private async revParse(mirror: string, rev: string): Promise<string | null> {
    try {
      const out = (await this.exec(this.hardened(["-C", mirror, "rev-parse", "--verify", "--quiet", `${rev}^{commit}`]),
        { env: this.baseEnv(), timeoutMs: this.opts.timeoutMs })).stdout.trim();
      return /^[0-9a-f]{40,64}$/.test(out) ? out : null;
    } catch {
      return null;
    }
  }

  /**
   * workDir, mirrors and jobs are private to the service account (0700 on
   * POSIX): the VM also hosts CI runners under other accounts. On Windows the
   * runbook sets an ACL on workDir instead.
   */
  private ensurePrivateDirs(): void {
    for (const d of [this.opts.workDir, join(this.opts.workDir, "mirrors"), join(this.opts.workDir, "jobs")]) {
      mkdirSync(d, { recursive: true, mode: 0o700 });
      if (process.platform !== "win32") chmodSync(d, 0o700);
    }
  }

  /**
   * `git ls-remote --heads` of a repository with exactly the auth and hardening
   * a checkout uses (`scanx setup`'s git check). Returns the number of branches;
   * a failure's message is masked like every other git error.
   */
  async lsRemote(repoUrl: string): Promise<number> {
    const n = normalizeRepoUrl(repoUrl);
    if ("error" in n) throw new Error(`${repoUrl}: ${n.error}`);
    mkdirSync(this.opts.workDir, { recursive: true, mode: 0o700 });
    const remote = this.opts.remoteOverride ? this.opts.remoteOverride(n.url) : n.url;
    const out = await this.git(["ls-remote", "--heads", remote], this.netEnv(n), `reading ${n.url}`);
    return out.split(/\r?\n/).filter((l) => /^[0-9a-f]{40,64}\s+refs\/heads\//.test(l)).length;
  }

  async checkout(repoUrl: string, ref: string | null): Promise<Checkout> {
    this.ensurePrivateDirs();
    const n = normalizeRepoUrl(repoUrl);
    if ("error" in n) throw new Error(`${repoUrl}: ${n.error}`);
    if (ref !== null && !validRef(ref)) throw new Error(`invalid ref '${ref}'`);
    const mirror = join(this.opts.workDir, "mirrors", n.host.replace(/:/g, "_"), ...n.path.split("/")) + ".git";
    const remote = this.opts.remoteOverride ? this.opts.remoteOverride(n.url) : n.url;
    return this.withLock(mirror, async () => {
      await this.syncMirror(n, remote, mirror);
      const { commit, branch } = await this.resolve(n.url, mirror, ref);
      const dir = join(this.opts.workDir, "jobs", `${Date.now()}-${randomBytes(4).toString("hex")}`);
      mkdirSync(dirname(dir), { recursive: true });
      // The committed bytes, whatever the service account's global autocrlf says.
      await this.git(["-C", mirror, "-c", "core.autocrlf=false", "worktree", "add", "--detach", dir, commit], this.baseEnv(),
        `checking out ${commit}`);
      const defaultBranch = await this.git(["-C", mirror, "symbolic-ref", "--short", "HEAD"], this.baseEnv(), "reading the default branch")
        .catch(() => "");
      return { dir, commit, branch, defaultBranch: defaultBranch || null, cleanup: () => this.remove(mirror, dir) };
    });
  }

  private async syncMirror(repo: NormalizedRepo, remote: string, mirror: string): Promise<void> {
    const url = repo.url;
    const fresh = !existsSync(join(mirror, "HEAD"));
    if (fresh) {
      mkdirSync(dirname(mirror), { recursive: true, mode: 0o700 });
      // A bare repo whose origin fetches branches and tags only, set up beside the final path and
      // renamed, so an interrupted setup never looks like a mirror.
      const tmp = `${mirror}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
      try {
        await this.git(["init", "--bare", "--quiet", tmp], this.baseEnv(), `creating the mirror of ${url}`);
        await this.git(["-C", tmp, "remote", "add", "origin", remote], this.baseEnv(), `creating the mirror of ${url}`);
        await this.git(["-C", tmp, "config", "--replace-all", "remote.origin.fetch", REFSPECS[0]!], this.baseEnv(), `creating the mirror of ${url}`);
        await this.git(["-C", tmp, "config", "--add", "remote.origin.fetch", REFSPECS[1]!], this.baseEnv(), `creating the mirror of ${url}`);
        renameSync(tmp, mirror);
      } catch (err) {
        rmSync(tmp, { recursive: true, force: true });
        throw err;
      }
    }
    await this.git(["-C", mirror, "fetch", "--prune", "--prune-tags", "--no-recurse-submodules", "origin", ...REFSPECS],
      this.netEnv(repo), `${fresh ? "cloning" : "fetching"} ${url}`);
    // The remote's default branch (set at the first fetch; it may change later).
    const head = await this.git(["-C", mirror, "ls-remote", "--symref", "origin", "HEAD"], this.netEnv(repo), `reading ${url} HEAD`);
    const b = /^ref: refs\/heads\/(\S+)\s+HEAD$/m.exec(head)?.[1];
    if (b && validRef(b)) await this.git(["-C", mirror, "symbolic-ref", "HEAD", `refs/heads/${b}`], this.baseEnv(), "updating HEAD");
  }

  private async resolve(url: string, mirror: string, ref: string | null): Promise<{ commit: string; branch: string | null }> {
    if (ref === null) {
      const b = await this.git(["-C", mirror, "symbolic-ref", "--short", "HEAD"], this.baseEnv(), `reading ${url} default branch`);
      const commit = await this.revParse(mirror, `refs/heads/${b}`);
      if (!commit) throw new Error(`${url}: default branch '${b}' has no commits`);
      return { commit, branch: b };
    }
    const head = await this.revParse(mirror, `refs/heads/${ref}`);
    if (head) return { commit: head, branch: ref };
    const tag = await this.revParse(mirror, `refs/tags/${ref}`);
    if (tag) return { commit: tag, branch: null };
    if (HEX.test(ref)) {
      const commit = await this.revParse(mirror, ref);
      if (commit) return { commit, branch: await this.branchAt(mirror, commit) };
    }
    throw new Error(`ref '${ref}' not found in ${url}`);
  }

  /** The branch whose head is this commit (the default branch when several are), else null. */
  private async branchAt(mirror: string, commit: string): Promise<string | null> {
    const out = await this.git(["-C", mirror, "for-each-ref", "--points-at", commit, "--format=%(refname:short)", "refs/heads"],
      this.baseEnv(), "listing branches");
    const names = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).sort();
    if (names.length === 0) return null;
    const def = await this.git(["-C", mirror, "symbolic-ref", "--short", "HEAD"], this.baseEnv(), "reading default branch").catch(() => "");
    return names.includes(def) ? def : names[0]!;
  }

  /**
   * At worker start (no job of this process is running): removes every job
   * checkout a crashed worker left behind and prunes the mirrors' worktree
   * records. One workDir belongs to one worker process.
   */
  async cleanupStale(): Promise<void> {
    const jobs = join(this.opts.workDir, "jobs");
    if (existsSync(jobs)) for (const e of readdirSync(jobs)) rmSync(join(jobs, e), { recursive: true, force: true });
    const walk = (dir: string): string[] => {
      if (!existsSync(dir)) return [];
      return readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory()).flatMap((e) => {
        const p = join(dir, e.name);
        return e.name.endsWith(".git") && existsSync(join(p, "HEAD")) ? [p] : walk(p);
      });
    };
    for (const mirror of walk(join(this.opts.workDir, "mirrors"))) {
      await this.withLock(mirror, () => this.git(["-C", mirror, "worktree", "prune"], this.baseEnv(), "pruning worktrees").catch(() => ""));
    }
  }

  private remove(mirror: string, dir: string): Promise<void> {
    return this.withLock(mirror, async () => {
      try {
        await this.git(["-C", mirror, "worktree", "remove", "--force", dir], this.baseEnv(), "removing the checkout");
      } catch {
        rmSync(dir, { recursive: true, force: true });
        await this.git(["-C", mirror, "worktree", "prune"], this.baseEnv(), "pruning worktrees").catch(() => {});
      }
    });
  }
}
