import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { defaultGitExec, GitWorkspace, type GitExec } from "../src/queue/git-workspace.js";

const TOKEN = "ghp_testtoken_0123456789abcdef";
const AZ = "azdo_pat_0123456789abcdef";

const git = (cwd: string, ...a: string[]) =>
  execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@x.test", "-c", "commit.gpgsign=false", ...a], { cwd, stdio: "pipe" })
    .toString().trim();

/** A work repo plus the bare "remote" it pushes to. */
function remote() {
  const root = mkdtempSync(join(tmpdir(), "scanx-qgit-"));
  const work = join(root, "work");
  const bare = join(root, "origin.git");
  execFileSync("git", ["init", "-q", "--bare", "-b", "main", bare]);
  execFileSync("git", ["init", "-q", "-b", "main", work]);
  writeFileSync(join(work, "a.txt"), "one\n");
  git(work, "add", ".");
  git(work, "commit", "-q", "-m", "one");
  git(work, "remote", "add", "origin", bare);
  git(work, "push", "-q", "origin", "main");
  return { root, work, bare, head: () => git(work, "rev-parse", "HEAD") };
}

function workspace(bare: string, spy: { args: string[][]; envs: Record<string, string | undefined>[] }, exec?: GitExec) {
  const workDir = mkdtempSync(join(tmpdir(), "scanx-qwork-"));
  const base = exec ?? defaultGitExec;
  const ws = new GitWorkspace({
    workDir,
    env: { ...process.env, SCANX_GITHUB_TOKEN: TOKEN, SCANX_AZDO_TOKEN: AZ },
    timeoutMs: 60_000,
    remoteOverride: () => pathToFileURL(bare).href,
    exec: (args, o) => { spy.args.push(args); spy.envs.push(o.env); return base(args, o); },
  });
  return { ws, workDir };
}

describe("GitWorkspace", { timeout: 120_000 }, () => {
  it("clones a mirror once, then fetches; checks out the default branch detached; cleanup removes the worktree", async () => {
    const r = remote();
    const spy = { args: [] as string[][], envs: [] as Record<string, string | undefined>[] };
    const { ws, workDir } = workspace(r.bare, spy);
    const a = await ws.checkout("https://github.com/acme/app", null);
    expect(a.commit).toBe(r.head());
    expect(a.branch).toBe("main");
    expect(readFileSync(join(a.dir, "a.txt"), "utf8")).toBe("one\n");
    expect(existsSync(join(workDir, "mirrors", "github.com", "acme", "app.git", "HEAD"))).toBe(true);
    expect(spy.args.filter((x) => x.includes("init"))).toHaveLength(1);
    await a.cleanup();
    expect(existsSync(a.dir)).toBe(false);

    writeFileSync(join(r.work, "a.txt"), "two\n");
    git(r.work, "commit", "-qam", "two");
    git(r.work, "push", "-q", "origin", "main");
    const b = await ws.checkout("https://github.com/acme/app.git", null);
    expect(b.commit).toBe(r.head());
    expect(readFileSync(join(b.dir, "a.txt"), "utf8")).toBe("two\n");
    expect(spy.args.filter((x) => x.includes("init"))).toHaveLength(1);
    expect(spy.args.some((x) => x.includes("fetch"))).toBe(true);
    await b.cleanup();
  });

  it("checks out a branch, a tag and a commit sha", async () => {
    const r = remote();
    const first = r.head();
    git(r.work, "tag", "v1");
    git(r.work, "checkout", "-q", "-b", "develop");
    writeFileSync(join(r.work, "a.txt"), "dev\n");
    git(r.work, "commit", "-qam", "dev");
    git(r.work, "push", "-q", "origin", "develop", "v1");
    const dev = r.head();
    const { ws } = workspace(r.bare, { args: [], envs: [] });

    const b = await ws.checkout("https://github.com/acme/app", "develop");
    expect(b).toMatchObject({ commit: dev, branch: "develop" });
    expect(readFileSync(join(b.dir, "a.txt"), "utf8")).toBe("dev\n");
    const t = await ws.checkout("https://github.com/acme/app", "v1");
    expect(t).toMatchObject({ commit: first, branch: null });
    // A pushed head commit: its branch is found from the branch it heads.
    const s = await ws.checkout("https://github.com/acme/app", dev);
    expect(s).toMatchObject({ commit: dev, branch: "develop" });
    // Only full commit ids: a short one could match an object no branch or tag holds.
    await expect(ws.checkout("https://github.com/acme/app", first.slice(0, 12))).rejects.toThrow(/not found/);
    for (const x of [b, t, s]) await x.cleanup();
  });

  it("fetches branches and tags only: a pull-request ref's commit cannot be checked out", async () => {
    const r = remote();
    writeFileSync(join(r.work, "a.txt"), "unmerged fork change\n");
    git(r.work, "commit", "-qam", "fork pr");
    const pr = r.head();
    git(r.work, "push", "-q", "origin", `${pr}:refs/pull/1/head`);
    git(r.work, "reset", "-q", "--hard", "HEAD~1");
    const spy = { args: [] as string[][], envs: [] as Record<string, string | undefined>[] };
    const { ws, workDir } = workspace(r.bare, spy);
    await expect(ws.checkout("https://github.com/acme/app", pr)).rejects.toThrow(/not found/);
    const refs = execFileSync("git", ["-C", join(workDir, "mirrors", "github.com", "acme", "app.git"), "for-each-ref", "--format=%(refname)"])
      .toString().trim().split(/\r?\n/);
    expect(refs.filter((x) => !(x.startsWith("refs/heads/") || x.startsWith("refs/tags/")))).toEqual([]);
  });

  it("an unknown or option-like ref is a clear error", async () => {
    const r = remote();
    const { ws } = workspace(r.bare, { args: [], envs: [] });
    await expect(ws.checkout("https://github.com/acme/app", "nope")).rejects.toThrow(/ref 'nope' not found/);
    await expect(ws.checkout("https://github.com/acme/app", "--upload-pack=evil")).rejects.toThrow(/invalid ref/);
    await expect(ws.checkout("https://github.com/acme/app", "a..b")).rejects.toThrow(/invalid ref/);
  });

  it("refuses a URL that does not normalise (no remote override can make it reachable)", async () => {
    const r = remote();
    const { ws } = workspace(r.bare, { args: [], envs: [] });
    await expect(ws.checkout("file:///etc", null)).rejects.toThrow(/https/);
  });

  it("the token travels only as a GIT_CONFIG http.extraHeader, never in argv; secrets are not passed to git otherwise", async () => {
    const r = remote();
    const spy = { args: [] as string[][], envs: [] as Record<string, string | undefined>[] };
    const { ws } = workspace(r.bare, spy);
    const a = await ws.checkout("https://github.com/acme/app", null);
    await a.cleanup();
    const b64 = Buffer.from(`x-access-token:${TOKEN}`).toString("base64");
    for (const argv of spy.args) {
      expect(argv.join(" ")).not.toContain(TOKEN);
      expect(argv.join(" ")).not.toContain(b64);
    }
    const net = spy.envs.find((e) => e.GIT_CONFIG_COUNT !== undefined)!;
    expect(net).toBeDefined();
    const i = Number(net.GIT_CONFIG_COUNT) - 1;
    expect(net[`GIT_CONFIG_KEY_${i}`]).toBe("http.extraHeader");
    expect(net[`GIT_CONFIG_VALUE_${i}`]).toBe(`Authorization: Basic ${b64}`);
    for (const e of spy.envs) {
      expect(e.GIT_TERMINAL_PROMPT).toBe("0");
      expect(e.SCANX_GITHUB_TOKEN).toBeUndefined();
      expect(e.SCANX_AZDO_TOKEN).toBeUndefined();
    }
  });

  it("Azure DevOps repos use the PAT as basic auth with an empty user", async () => {
    const r = remote();
    const spy = { args: [] as string[][], envs: [] as Record<string, string | undefined>[] };
    const { ws } = workspace(r.bare, spy);
    const a = await ws.checkout("https://acme.visualstudio.com/Proj/_git/app", null);
    await a.cleanup();
    const net = spy.envs.find((e) => e.GIT_CONFIG_COUNT !== undefined)!;
    const i = Number(net.GIT_CONFIG_COUNT) - 1;
    expect(net[`GIT_CONFIG_VALUE_${i}`]).toBe(`Authorization: Basic ${Buffer.from(`:${AZ}`).toString("base64")}`);
  });

  it("a repo of an owner with its own SCANX_GITHUB_TOKEN_<OWNER> uses that token; other owners the shared one", async () => {
    const r = remote();
    const header = (t: string) => `Authorization: Basic ${Buffer.from(`x-access-token:${t}`).toString("base64")}`;
    const OWN = "ghp_owner_token_0123456789abcdef";
    const envs: Record<string, string | undefined>[] = [];
    const ws = new GitWorkspace({
      workDir: mkdtempSync(join(tmpdir(), "scanx-qwork-")),
      env: { ...process.env, SCANX_GITHUB_TOKEN: TOKEN, SCANX_GITHUB_TOKEN_ACME_PLATFORM_PRODUCTS: OWN },
      timeoutMs: 60_000, remoteOverride: () => pathToFileURL(r.bare).href,
      exec: (args, o) => { envs.push(o.env); return defaultGitExec(args, o); },
    });
    const headers = () => envs.flatMap((e) => Object.values(e).filter((v) => v?.startsWith("Authorization:")));
    await ws.lsRemote("https://github.com/Acme-Platform-Products/app");
    expect(new Set(headers())).toEqual(new Set([header(OWN)]));
    envs.length = 0;
    await ws.lsRemote("https://github.com/acme/app");
    expect(new Set(headers())).toEqual(new Set([header(TOKEN)]));
    for (const e of envs) expect(Object.keys(e).filter((k) => k.startsWith("SCANX_"))).toEqual([]);

    const failing = new GitWorkspace({
      workDir: mkdtempSync(join(tmpdir(), "scanx-qwork-")), env: { SCANX_GITHUB_TOKEN_ACME: OWN }, timeoutMs: 60_000,
      exec: async () => { throw new Error(`fatal: auth failed ${OWN} ${Buffer.from(`x-access-token:${OWN}`).toString("base64")}`); },
    });
    const err = await failing.lsRemote("https://github.com/acme/app").then(() => null, (e: Error) => e);
    expect(err!.message).not.toContain(OWN);
    expect(err!.message).not.toContain(Buffer.from(`x-access-token:${OWN}`).toString("base64"));
  });

  it("a failing git command's error never carries the token or its header", async () => {
    const r = remote();
    const b64 = Buffer.from(`x-access-token:${TOKEN}`).toString("base64");
    const failing: GitExec = async (args, o) => {
      if (args.includes("fetch")) {
        throw new Error(`fatal: unable to access 'https://x-access-token:${TOKEN}@github.com/acme/app/': header ${o.env.GIT_CONFIG_VALUE_0 ?? ""} ${b64} ${TOKEN}`);
      }
      return defaultGitExec(args, o);
    };
    const { ws } = workspace(r.bare, { args: [], envs: [] }, failing);
    const err = await ws.checkout("https://github.com/acme/app", null).then(() => null, (e: Error) => e);
    expect(err).not.toBeNull();
    expect(err!.message).toMatch(/cloning https:\/\/github\.com\/acme\/app/);
    expect(err!.message).not.toContain(TOKEN);
    expect(err!.message).not.toContain(b64);
  });

  it("checks out without LFS smudge filters, hooks or symlinks, whatever the service account's git config says", async () => {
    const r = remote();
    // The repo: an LFS-tracked pointer file, an .lfsconfig pointing elsewhere, and a symlink.
    writeFileSync(join(r.work, ".gitattributes"), "*.bin filter=lfs diff=lfs merge=lfs -text\n");
    const pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "0".repeat(64) + "\nsize 12\n";
    writeFileSync(join(r.work, "a.bin"), pointer);
    writeFileSync(join(r.work, ".lfsconfig"), "[lfs]\n\turl = https://lfs.invalid/x\n");
    git(r.work, "-c", "filter.lfs.clean=cat", "-c", "filter.lfs.smudge=cat", "-c", "filter.lfs.required=false", "add", ".");
    const blob = execFileSync("git", ["hash-object", "-w", "--stdin"], { cwd: r.work, input: "/etc/passwd" }).toString().trim();
    git(r.work, "update-index", "--add", "--cacheinfo", `120000,${blob},link`);
    git(r.work, "-c", "filter.lfs.clean=cat", "-c", "filter.lfs.required=false", "commit", "-q", "--no-verify", "-m", "lfs and a symlink");
    git(r.work, "push", "-q", "--no-verify", "origin", "main");

    // The machine's global git config: an LFS filter that fails if run, and a hook that leaves a marker.
    const cfgDir = mkdtempSync(join(tmpdir(), "scanx-gcfg-"));
    const hooks = join(cfgDir, "hooks");
    mkdirSync(hooks);
    const marker = join(cfgDir, "hook-ran").replace(/\\/g, "/");
    writeFileSync(join(hooks, "post-checkout"), `#!/bin/sh\necho ran > "${marker}"\n`, { mode: 0o755 });
    const globalCfg = join(cfgDir, "gitconfig");
    writeFileSync(globalCfg, `[filter "lfs"]\n\tsmudge = false\n\tprocess = false\n\trequired = true\n[core]\n\thooksPath = ${hooks.replace(/\\/g, "/")}\n\tsymlinks = true\n`);

    const ws = new GitWorkspace({
      workDir: mkdtempSync(join(tmpdir(), "scanx-qwork-")), env: { ...process.env, GIT_CONFIG_GLOBAL: globalCfg }, timeoutMs: 60_000,
      remoteOverride: () => pathToFileURL(r.bare).href,
    });
    const co = await ws.checkout("https://github.com/acme/app", null);
    expect(readFileSync(join(co.dir, "a.bin"), "utf8")).toBe(pointer);
    expect(lstatSync(join(co.dir, "link")).isSymbolicLink()).toBe(false);
    expect(readFileSync(join(co.dir, "link"), "utf8")).toBe("/etc/passwd");
    expect(existsSync(marker)).toBe(false);
    await co.cleanup();
  });

  it("cleanupStale removes checkouts a crashed worker left behind and prunes their worktree records", async () => {
    const r = remote();
    const { ws, workDir } = workspace(r.bare, { args: [], envs: [] });
    const left = await ws.checkout("https://github.com/acme/app", null); // never cleaned up: the worker "crashed"
    expect(existsSync(left.dir)).toBe(true);
    const restarted = new GitWorkspace({ workDir, env: process.env, timeoutMs: 60_000 });
    await restarted.cleanupStale();
    expect(readdirSync(join(workDir, "jobs"))).toEqual([]);
    const list = execFileSync("git", ["-C", join(workDir, "mirrors", "github.com", "acme", "app.git"), "worktree", "list", "--porcelain"])
      .toString();
    expect(list.match(/^worktree /gm)).toHaveLength(1);
  });

  it.skipIf(process.platform === "win32")("keeps workDir, mirrors and jobs private to the service account (0700)", async () => {
    const r = remote();
    const { ws, workDir } = workspace(r.bare, { args: [], envs: [] });
    const co = await ws.checkout("https://github.com/acme/app", null);
    for (const d of [workDir, join(workDir, "mirrors"), join(workDir, "jobs")]) expect(statSync(d).mode & 0o077, d).toBe(0);
    await co.cleanup();
  });

  it("two jobs on one repo at once share the mirror safely", async () => {
    const r = remote();
    const { ws } = workspace(r.bare, { args: [], envs: [] });
    const [a, b] = await Promise.all([ws.checkout("https://github.com/acme/app", null), ws.checkout("https://github.com/acme/app", null)]);
    expect(a.dir).not.toBe(b.dir);
    expect(a.commit).toBe(b.commit);
    await Promise.all([a.cleanup(), b.cleanup()]);
  });
});
