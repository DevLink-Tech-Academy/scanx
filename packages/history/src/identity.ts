import { execFile } from "node:child_process";
import { basename, relative, sep } from "node:path";
import { promisify } from "node:util";
import type { HistorySettings } from "./settings.js";

const run = promisify(execFile);

/** One git call, no shell. Any failure (git missing, not a repository, no remote) is null — never an exception. */
async function git(cwd: string, ...args: string[]): Promise<string | null> {
  try {
    return (await run("git", args, { cwd, windowsHide: true, maxBuffer: 1 << 24 })).stdout.trim();
  } catch {
    return null;
  }
}

/**
 * A remote URL as a stable repository id: `git@github.com:org/app.git`,
 * `https://user:token@github.com/org/app.git/`, `ssh://git@host:2222/org/app`
 * all become `host/org/app` (lower-case, no user info, port, `.git` or trailing slash).
 */
export function normalizeRemote(url: string): string {
  let s = url.trim();
  const scp = /^[^@\s/]+@([^:\s/]+):(?!\/)(.+)$/.exec(s);
  if (scp) s = `${scp[1]}/${scp[2]}`;
  else s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/^[^@/]*@/, "");
  const slash = s.indexOf("/");
  const host = (slash < 0 ? s : s.slice(0, slash)).replace(/:\d+$/, "").toLowerCase();
  const path = (slash < 0 ? "" : s.slice(slash + 1)).replace(/\/+$/, "").replace(/\.git$/i, "").toLowerCase();
  return path ? `${host}/${path}` : host;
}

/** Who and what a scan was of. Git fields are null outside a repository or without git. */
export interface ScanIdentity {
  projectKey: string;
  projectName: string;
  repoId: string | null;
  rootCommit: string | null;
  remoteUrl: string | null;
  branch: string | null;
  commitSha: string | null;
  /** ISO 8601 committer date of the scanned commit. */
  commitTime: string | null;
  committerName: string | null;
  committerEmail: string | null;
  authorName: string | null;
  authorEmail: string | null;
  dirty: boolean | null;
  /** The trunk; null when it cannot be detected (the stored project value is used). */
  mainBranch: string | null;
}

/**
 * The repository's trunk: a local `main` / `master`, else the remote's default
 * (`refs/remotes/origin/HEAD`), else a remote `origin/main` / `origin/master`
 * (CI checkouts are often detached with no local branches). Null when none is
 * found — the caller then keeps the project's stored main branch.
 */
async function detectMainBranch(cwd: string): Promise<string | null> {
  const exists = async (ref: string) => (await git(cwd, "rev-parse", "--verify", "--quiet", ref)) !== null;
  for (const b of ["main", "master"]) if (await exists(`refs/heads/${b}`)) return b;
  const originHead = await git(cwd, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD");
  if (originHead?.startsWith("refs/remotes/origin/")) return originHead.slice("refs/remotes/origin/".length);
  for (const b of ["main", "master"]) if (await exists(`refs/remotes/origin/${b}`)) return b;
  return null;
}

async function remoteOf(cwd: string): Promise<string | null> {
  const origin = await git(cwd, "remote", "get-url", "origin");
  if (origin) return origin;
  const first = (await git(cwd, "remote"))?.split(/\r?\n/).find(Boolean);
  return first ? git(cwd, "remote", "get-url", first) : null;
}

export async function resolveIdentity(
  rootDir: string,
  settings: Pick<HistorySettings, "project" | "repoId" | "mainBranch">,
  branchOverride?: string,
): Promise<ScanIdentity> {
  const top = await git(rootDir, "rev-parse", "--show-toplevel");
  const inRepo = !!top;
  const rawRemote = inRepo ? await remoteOf(rootDir) : null;
  const remoteUrl = rawRemote ? normalizeRemote(rawRemote) : null;
  const head = inRepo ? await git(rootDir, "log", "-1", "--format=%H%x00%cI%x00%cn%x00%ce%x00%an%x00%ae") : null;
  const parts = head ? head.split("\0").map((v) => v || null) : [];
  const roots = inRepo ? await git(rootDir, "rev-list", "--max-parents=0", "HEAD") : null;
  const rootCommit = roots?.split(/\r?\n/).filter(Boolean).at(-1) ?? null;
  const abbrev = inRepo ? await git(rootDir, "rev-parse", "--abbrev-ref", "HEAD") : null;
  const branch = branchOverride ?? (abbrev && abbrev !== "HEAD" ? abbrev : null);
  const status = inRepo ? await git(rootDir, "status", "--porcelain") : null;
  const mainBranch = settings.mainBranch ?? (inRepo ? await detectMainBranch(rootDir) : null);
  const folder = basename(top || rootDir);
  // Fingerprints are relative to the scan root, so a scan of a subdirectory is
  // its own scope: `github.com/org/app:svc/api` (an explicit history.project wins).
  const scope = top ? relative(top, rootDir).split(sep).join("/") : "";
  const base = remoteUrl ?? folder;
  const projectKey = settings.project ?? (scope && !scope.startsWith("..") ? `${base}:${scope}` : base);
  return {
    projectKey,
    projectName: projectKey,
    repoId: settings.repoId ?? remoteUrl,
    rootCommit,
    remoteUrl,
    branch,
    commitSha: parts[0] ?? null,
    commitTime: parts[1] ?? null,
    committerName: parts[2] ?? null,
    committerEmail: parts[3] ?? null,
    authorName: parts[4] ?? null,
    authorEmail: parts[5] ?? null,
    dirty: status === null ? null : status !== "",
    mainBranch,
  };
}
