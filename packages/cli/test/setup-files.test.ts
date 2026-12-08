import { mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { parseEnvFile } from "../src/queue/env-file.js";
import { mergeScanxYaml, serializeEnv, writeEnvFile, writeFileAtomic } from "../src/setup/files.js";

describe("serializeEnv", () => {
  it("round-trips awkward values through the worker's env-file parser", () => {
    const values = {
      A: "plain", B: "has # hash", C: " lead and trail ", D: 'quo"te', E: "it's", F: "$HOME `x` \\n", G: "",
      H: "'wrapped'", I: '"wrapped"', URL: "postgres://u:p%40ss@db:5432/scanx",
    };
    expect(parseEnvFile(serializeEnv(null, values))).toEqual(values);
  });

  it("keeps unknown keys and comments of an existing file, replaces ours in place, appends new ones", () => {
    const old = "# my notes\nHTTPS_PROXY=http://proxy:3128\nSCANX_SMTP_HOST=old.example\n\nexport OTHER='x'\n";
    const text = serializeEnv(old, { SCANX_SMTP_HOST: "smtp.example", SCANX_SMTP_PORT: "2525" });
    expect(text).toContain("# my notes");
    expect(parseEnvFile(text)).toEqual({ HTTPS_PROXY: "http://proxy:3128", SCANX_SMTP_HOST: "smtp.example", OTHER: "x", SCANX_SMTP_PORT: "2525" });
    expect(text.indexOf("SCANX_SMTP_HOST")).toBeLessThan(text.indexOf("OTHER"));
  });

  it("keeps per-owner git tokens added by hand when the wizard rewrites the file", () => {
    const old = "SCANX_GITHUB_TOKEN=shared\nSCANX_GITHUB_TOKEN_EXAMPLELABS=per-owner\nSCANX_AZDO_TOKEN_CONTOSO=per-org\n";
    const text = serializeEnv(old, { SCANX_GITHUB_TOKEN: "rotated", SCANX_DB_URL: "postgres://w:p@db/scanx" });
    expect(parseEnvFile(text)).toEqual({
      SCANX_GITHUB_TOKEN: "rotated", SCANX_GITHUB_TOKEN_EXAMPLELABS: "per-owner", SCANX_AZDO_TOKEN_CONTOSO: "per-org", SCANX_DB_URL: "postgres://w:p@db/scanx",
    });
  });

  it("a null value removes the variable (e.g. email switched off)", () => {
    const text = serializeEnv("SCANX_SMTP_HOST='a'\nOTHER=1\nSCANX_SMTP_PASSWORD='p'\n", { SCANX_SMTP_HOST: null, SCANX_SMTP_PASSWORD: null, NEW: null });
    expect(parseEnvFile(text)).toEqual({ OTHER: "1" });
  });

  it("refuses values it cannot write safely (newline, NUL, both quote kinds with escapes)", () => {
    expect(() => serializeEnv(null, { A: "a\nb" })).toThrow(/A/);
    expect(() => serializeEnv(null, { A: "a\0b" })).toThrow(/A/);
    expect(() => serializeEnv(null, { A: `it's "$x"` })).toThrow(/A/);
    expect(() => serializeEnv(null, { "BAD KEY": "x" })).toThrow(/BAD KEY/);
  });

  it("never puts a value in an error message", () => {
    try {
      serializeEnv(null, { SCANX_SMTP_PASSWORD: "top\nsecret" });
      expect.unreachable();
    } catch (err) {
      expect(String(err)).not.toContain("secret");
    }
  });
});

describe("writeFileAtomic / writeEnvFile", () => {
  interface Call { cmd: string; args: string[] }
  const fakeExec = (calls: Call[], out: Record<string, string> = {}) => async (cmd: string, args: string[]) => {
    calls.push({ cmd, args });
    return { stdout: out[`${cmd} ${args.join(" ")}`] ?? "", stderr: "" };
  };

  it("replaces the file whole and leaves no temp file behind", () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-f-"));
    const p = join(dir, "sub", "scanx.yaml");
    writeFileAtomic(p, "a: 1\n");
    writeFileAtomic(p, "a: 2\n");
    expect(readFileSync(p, "utf8")).toBe("a: 2\n");
    expect(readdirSync(join(dir, "sub"))).toEqual(["scanx.yaml"]);
  });

  it.skipIf(process.platform === "win32")("POSIX: mode 0600 even over an existing world-readable file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-f-"));
    const p = join(dir, "worker.env");
    writeFileSync(p, "OLD=1\n", { mode: 0o644 });
    await writeEnvFile(p, "A='1'\n", { platform: process.platform, isRoot: false, exec: fakeExec([]) });
    expect(statSync(p).mode & 0o777).toBe(0o600);
  });

  it("as root on POSIX: the file is chowned to the service account before it is moved into place", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-f-"));
    const p = join(dir, "worker.env");
    const calls: Call[] = [];
    const chowned: [string, number, number][] = [];
    await writeEnvFile(p, "A='1'\n", {
      platform: "linux", isRoot: true, account: "scanx",
      exec: fakeExec(calls, { "id -u scanx": "998\n", "id -g scanx": "997\n" }),
      chown: (f, uid, gid) => { chowned.push([f, uid, gid]); },
    });
    expect(calls).toEqual([{ cmd: "id", args: ["-u", "scanx"] }, { cmd: "id", args: ["-g", "scanx"] }]);
    expect(chowned).toHaveLength(1);
    expect(chowned[0]![0]).not.toBe(p);
    expect(chowned[0]!.slice(1)).toEqual([998, 997]);
    expect(readFileSync(p, "utf8")).toBe("A='1'\n");
  });

  it("Windows: icacls removes inheritance and grants only the account (read), Administrators and SYSTEM", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-f-"));
    const p = join(dir, "worker.env");
    const calls: Call[] = [];
    await writeEnvFile(p, "A='1'\n", { platform: "win32", isRoot: false, account: "CORP\\svc-scanx", exec: fakeExec(calls) });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.cmd).toBe("icacls");
    expect(calls[0]!.args.slice(1)).toEqual(["/inheritance:r", "/grant:r", "CORP\\svc-scanx:(R)", "*S-1-5-32-544:(F)", "*S-1-5-18:(F)"]);
    expect(calls[0]!.args[0]).not.toBe(p); // applied to the temp file, before it holds the final name
    expect(readFileSync(p, "utf8")).toBe("A='1'\n");
  });

  it("Windows without an account: Administrators and SYSTEM only", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-f-"));
    const calls: Call[] = [];
    await writeEnvFile(join(dir, "w.env"), "A='1'\n", { platform: "win32", isRoot: false, exec: fakeExec(calls) });
    expect(calls[0]!.args.slice(1)).toEqual(["/inheritance:r", "/grant:r", "*S-1-5-32-544:(F)", "*S-1-5-18:(F)"]);
  });

  it("Windows: the ACL is applied while the temp file is still empty (no readable window for the secrets)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-f-"));
    const sizes: number[] = [];
    await writeEnvFile(join(dir, "w.env"), "SECRET='x'\n", {
      platform: "win32", isRoot: false, account: "svc",
      exec: async (_cmd, args) => { sizes.push(statSync(args[0]!).size); return { stdout: "", stderr: "" }; },
    });
    expect(sizes).toEqual([0]);
    expect(readFileSync(join(dir, "w.env"), "utf8")).toBe("SECRET='x'\n");
  });

  it("a failed ACL leaves no file and no temp file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-setup-f-"));
    const p = join(dir, "w.env");
    await expect(writeEnvFile(p, "A='1'\n", { platform: "win32", isRoot: false, exec: async () => { throw new Error("icacls failed"); } }))
      .rejects.toThrow(/icacls/);
    expect(readdirSync(dir)).toEqual([]);
  });
});

describe("mergeScanxYaml", () => {
  it("sets dotted keys and keeps unknown keys, other values and comments", () => {
    const old = "# central worker config\nanalyzers: [secrets, sast]\ncustom:\n  a: 1 # mine\nqueue:\n  concurrency: 4\n  allowedRepos: ['https://github.com/old/*']\n";
    const text = mergeScanxYaml(old, {
      "queue.allowedRepos": ["https://github.com/acme/**"], "queue.workDir": ".scanx-work", "email.mode": "new-only", "history.schema": "scanx",
    });
    expect(text).toContain("# central worker config");
    expect(text).toContain("# mine");
    expect(parse(text)).toEqual({
      analyzers: ["secrets", "sast"], custom: { a: 1 },
      queue: { concurrency: 4, allowedRepos: ["https://github.com/acme/**"], workDir: ".scanx-work" },
      email: { mode: "new-only" }, history: { schema: "scanx" },
    });
  });

  it("a block that is empty or null in the file is replaced by a map", () => {
    expect(parse(mergeScanxYaml("queue:\n  # nothing yet\nemail: ~\n", { "queue.listenPort": 8088, "email.mode": "always" })))
      .toEqual({ queue: { listenPort: 8088 }, email: { mode: "always" } });
  });

  it("starts a new file, and an undefined value removes the key", () => {
    expect(parse(mergeScanxYaml(null, { "queue.listenPort": 8088 }))).toEqual({ queue: { listenPort: 8088 } });
    expect(parse(mergeScanxYaml("queue:\n  listenPort: 8088\n  concurrency: 2\n", { "queue.listenPort": undefined }))).toEqual({ queue: { concurrency: 2 } });
  });
});
