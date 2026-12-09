import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { normalizeRemote, resolveIdentity } from "@scanx-sec/history";

const git = (cwd: string, ...a: string[]) =>
  execFileSync("git", a, { cwd, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();

/** A throwaway repository with one commit whose author and committer differ. */
function repo(): string {
  const d = mkdtempSync(join(tmpdir(), "scanx-id-"));
  git(d, "init", "-q", "-b", "main");
  git(d, "config", "user.name", "Ada Committer");
  git(d, "config", "user.email", "ada@example.test");
  git(d, "config", "commit.gpgsign", "false");
  writeFileSync(join(d, "a.txt"), "x");
  git(d, "add", "a.txt");
  execFileSync("git", ["commit", "-q", "-m", "init"], {
    cwd: d, stdio: "ignore",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Bob Author", GIT_AUTHOR_EMAIL: "bob@example.test", GIT_AUTHOR_DATE: "2026-01-02T03:04:05Z",
      GIT_COMMITTER_NAME: "Ada Committer", GIT_COMMITTER_EMAIL: "ada@example.test", GIT_COMMITTER_DATE: "2026-01-02T03:04:05Z",
    },
  });
  git(d, "remote", "add", "origin", "git@GitHub.com:Org/App.git");
  return d;
}

describe("normalizeRemote", () => {
  it.each([
    ["git@github.com:org/app.git", "github.com/org/app"],
    ["https://github.com/org/app", "github.com/org/app"],
    ["https://user:token@GitHub.com/org/app.git/", "github.com/org/app"],
    ["ssh://git@gitlab.example.com:2222/grp/sub/app.git", "gitlab.example.com/grp/sub/app"],
  ])("%s -> %s", (input, want) => expect(normalizeRemote(input)).toBe(want));
});

// Every test builds a git repository and resolveIdentity runs several git commands: slow where process spawns are slow (Windows, loaded CI).
describe("resolveIdentity", { timeout: 60_000 }, () => {
  it("reads repo id, root commit, branch, commit, committer and author from git", async () => {
    const d = repo();
    const id = await resolveIdentity(d, {});
    expect(id).toMatchObject({
      projectKey: "github.com/org/app", repoId: "github.com/org/app", remoteUrl: "github.com/org/app",
      branch: "main", mainBranch: "main", dirty: false,
      committerName: "Ada Committer", committerEmail: "ada@example.test",
      authorName: "Bob Author", authorEmail: "bob@example.test",
    });
    expect(id.commitSha).toMatch(/^[0-9a-f]{40}$/);
    expect(id.rootCommit).toBe(id.commitSha);
    expect(new Date(id.commitTime!).toISOString()).toBe("2026-01-02T03:04:05.000Z");
  });
  it("works from a subdirectory and honours project / repoId / branch overrides", async () => {
    const d = repo();
    mkdirSync(join(d, "svc"));
    writeFileSync(join(d, "svc", "b.txt"), "y");
    const id = await resolveIdentity(join(d, "svc"), { project: "acme/shop", repoId: "4242" }, "release/1.2");
    expect(id).toMatchObject({ projectKey: "acme/shop", repoId: "4242", branch: "release/1.2", dirty: true });
  });
  it("falls back to the folder name with null git fields outside a repository", async () => {
    const d = mkdtempSync(join(tmpdir(), "plain-proj-"));
    const id = await resolveIdentity(d, {});
    expect(id.projectKey).toMatch(/^plain-proj-/);
    expect(id).toMatchObject({
      repoId: null, rootCommit: null, remoteUrl: null, branch: null, commitSha: null,
      committerEmail: null, authorEmail: null, dirty: null, mainBranch: null,
    });
  });
  it("a detached HEAD gives a null branch", async () => {
    const d = repo();
    git(d, "checkout", "-q", "--detach");
    expect((await resolveIdentity(d, {})).branch).toBeNull();
  });
  it("a scan of a subdirectory is its own project scope (fingerprints are relative to the scan root)", async () => {
    const d = repo();
    mkdirSync(join(d, "svc", "api"), { recursive: true });
    const id = await resolveIdentity(join(d, "svc", "api"), {});
    expect(id.projectKey).toBe("github.com/org/app:svc/api");
    expect(id.repoId).toBe("github.com/org/app");
    expect((await resolveIdentity(join(d, "svc", "api"), { project: "acme/shop" })).projectKey).toBe("acme/shop");
  });
  it("finds the main branch from the remote's HEAD in a detached CI checkout without local branches", async () => {
    const d = repo();
    git(d, "update-ref", "refs/remotes/origin/trunk", "HEAD");
    git(d, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk");
    git(d, "checkout", "-q", "--detach");
    git(d, "branch", "-D", "main");
    expect((await resolveIdentity(d, {})).mainBranch).toBe("trunk");
  });
  it("an undetectable main branch is null (the stored project value is used instead)", async () => {
    const d = repo();
    git(d, "checkout", "-q", "--detach");
    git(d, "branch", "-D", "main");
    expect((await resolveIdentity(d, {})).mainBranch).toBeNull();
  });
  it("a repository whose only branch is master uses master as the main branch", async () => {
    const d = repo();
    git(d, "branch", "-m", "main", "master");
    expect((await resolveIdentity(d, {})).mainBranch).toBe("master");
  });
});
