import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import {
  dockerCompose, dockerfile, envExample, runService, systemdUnit, winswXml, type ServiceArgs, type ServiceDeps,
} from "../src/queue/service.js";

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));
const lf = (s: string) => s.replace(/\r\n/g, "\n");
const golden = (p: string) => lf(readFileSync(here(p), "utf8"));

describe("generated service files (golden)", () => {
  it("WinSW XML", () => {
    expect(winswXml({
      name: "scanx-worker", nodePath: "C:\\Program Files\\nodejs\\node.exe", mainJs: "D:\\scanx\\packages\\cli\\dist\\main.js",
      workdir: "D:\\scanx worker", envFile: "D:\\scanx worker\\worker.env", concurrency: 3, listen: 8080, user: "CORP\\svc-scanx",
      stopTimeoutSec: 330,
    })).toBe(golden("./fixtures/service/scanx-worker.xml"));
  });

  it("WinSW XML escapes markup and omits optional parts", () => {
    const x = winswXml({ name: "w", nodePath: "C:\\n&n\\node.exe", mainJs: "C:\\a<b>\\main.js", workdir: "C:\\w", stopTimeoutSec: 60 });
    expect(x).toContain("<executable>C:\\n&amp;n\\node.exe</executable>");
    expect(x).toContain("C:\\a&lt;b&gt;\\main.js");
    expect(x).not.toContain("--env-file");
    expect(x).not.toContain("<serviceaccount>");
  });

  it("WinSW arguments survive a path ending in a backslash (a drive root)", () => {
    const x = winswXml({ name: "w", nodePath: "C:\\node.exe", mainJs: "C:\\scanx\\main.js", workdir: "D:\\", envFile: "D:\\", stopTimeoutSec: 60 });
    // Windows argv rules: a backslash before the closing quote must be doubled, or it escapes the quote.
    expect(x).toContain('--path "D:\\\\" --env-file "D:\\\\"');
  });

  it("systemd unit", () => {
    expect(systemdUnit({
      name: "scanx-worker", nodePath: "/usr/bin/node", mainJs: "/opt/scanx/packages/cli/dist/main.js", workdir: "/srv/scanx",
      envFile: "/etc/scanx/worker.env", concurrency: 3, listen: 8080, user: "scanx", readWritePaths: ["/srv/scanx", "/var/lib/scanx-work"],
      stopTimeoutSec: 330,
    })).toBe(golden("./fixtures/service/scanx-worker.service"));
  });

  it("systemd unit quotes paths with spaces", () => {
    const u = systemdUnit({ name: "w", nodePath: "/opt/my node/node", mainJs: "/opt/scanx/main.js", workdir: "/srv/a b", user: "scanx",
      readWritePaths: ["/srv/a b"], stopTimeoutSec: 60 });
    expect(u).toContain('ExecStart="/opt/my node/node" /opt/scanx/main.js worker --path "/srv/a b"');
    expect(u).toContain('ReadWritePaths="/srv/a b"');
    expect(u).not.toMatch(/^EnvironmentFile=/m);
  });

  it("the Docker files in ci/docker are exactly what the generator writes", () => {
    expect(dockerfile()).toBe(golden("../../../ci/docker/Dockerfile"));
    expect(dockerCompose({ context: "../..", concurrency: 2, listen: 8080, stopTimeoutSec: 330 })).toBe(golden("../../../ci/docker/docker-compose.yml"));
    expect(envExample()).toBe(golden("../../../ci/docker/.env.example"));
  });

  it("compose: worker restarts always, reads .env, keeps its work dir in a volume; postgres gets only its own variables", () => {
    const c = parse(dockerCompose({ context: "/opt/scanx", concurrency: 4, stopTimeoutSec: 60 })) as {
      services: Record<string, Record<string, unknown>>; volumes: Record<string, unknown>;
    };
    const w = c.services.worker!;
    expect(w.restart).toBe("always");
    expect(w.env_file).toBe(".env");
    expect(w.command).toEqual(["worker", "--path", "/var/lib/scanx", "--concurrency", "4"]);
    expect(w.ports).toBeUndefined();
    expect(w.volumes).toContain("scanx-work:/var/lib/scanx/.scanx-work");
    // A missing scanx.yaml must fail `up`, not silently become an empty directory.
    expect(w.volumes).toContainEqual({
      type: "bind", source: "./scanx.yaml", target: "/var/lib/scanx/scanx.yaml", read_only: true, bind: { create_host_path: false },
    });
    expect(c.services.postgres!.env_file).toBeUndefined();
    expect(c.services.postgres!.healthcheck).toBeDefined();
    expect(Object.keys(c.volumes)).toEqual(["scanx-work", "scanx-db"]);
  });

  it("the image build context never includes .env files, work dirs, node_modules, builds or git data", () => {
    const ignore = golden("../../../.dockerignore").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
    for (const e of ["**/.env", "**/.env.*", "**/*.env", "**/.scanx-work", "**/node_modules",
      "**/dist", ".git"]) expect(ignore, e).toContain(e);
    // The Dockerfile copies the whole context only because .dockerignore filters it.
    expect(dockerfile()).toMatch(/^COPY \. \.$/m);
  });

  it(".env.example holds placeholders only", () => {
    for (const line of envExample().split("\n").filter((l) => l && !l.startsWith("#"))) {
      const [k, v] = [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)];
      if (/PASSWORD|TOKEN|SECRET|_USER$/.test(k) && k !== "POSTGRES_USER") expect(v, k).toBe("change-me");
      if (k === "SCANX_DB_URL") expect(v).toContain(":change-me@");
    }
  });
});

interface Call { cmd: string; args: string[] }
function deps(hostPlatform: NodeJS.Platform, calls: Call[]): ServiceDeps {
  return {
    hostPlatform, nodePath: "/usr/bin/node", mainJs: "/opt/scanx/packages/cli/dist/main.js", repoRoot: "/opt/scanx",
    exec: async (cmd, args) => { calls.push({ cmd, args }); return { stdout: "ok", stderr: "" }; },
  };
}
const args = (o: Partial<ServiceArgs>): ServiceArgs => ({
  platform: "systemd", name: "scanx-worker", workdir: mkdtempSync(join(tmpdir(), "scanx-svc-wd-")), dryRun: false, ...o,
});

describe("scanx service", () => {
  it("refuses to install for another platform unless --dry-run", async () => {
    const calls: Call[] = [];
    const w = await runService("install", args({ platform: "windows", winsw: "x.exe" }), deps("linux", calls));
    expect(w.exitCode).toBe(1);
    expect(w.output).toMatch(/--platform windows installs only on Windows/);
    const s = await runService("install", args({ platform: "systemd" }), deps("win32", calls));
    expect(s.exitCode).toBe(1);
    expect(s.output).toMatch(/--platform systemd installs only on Linux/);
    expect(calls).toEqual([]);
  });

  it("--dry-run writes only into --out and runs nothing", async () => {
    const calls: Call[] = [];
    const out = mkdtempSync(join(tmpdir(), "scanx-svc-out-"));
    const r = await runService("install", args({ platform: "systemd", out, dryRun: true, envFile: "/etc/scanx/worker.env" }), deps("win32", calls));
    expect(r.exitCode).toBe(0);
    expect(readdirSync(out)).toEqual(["scanx-worker.service"]);
    expect(r.output).toContain(join(out, "scanx-worker.service"));
    expect(r.output).toMatch(/dry run/);
    expect(calls).toEqual([]);
  });

  it("--dry-run without --out prints the file instead of writing it", async () => {
    const calls: Call[] = [];
    const r = await runService("install", args({ platform: "systemd", dryRun: true }), deps("linux", calls));
    expect(r.exitCode).toBe(0);
    expect(r.output).toContain("[Service]");
    expect(calls).toEqual([]);
  });

  it("systemd install writes the unit and enables it", async () => {
    const calls: Call[] = [];
    const out = mkdtempSync(join(tmpdir(), "scanx-svc-out-"));
    const r = await runService("install", args({ platform: "systemd", out, user: "svc" }), deps("linux", calls));
    expect(r.exitCode).toBe(0);
    expect(readFileSync(join(out, "scanx-worker.service"), "utf8")).toContain("User=svc");
    expect(calls).toEqual([
      { cmd: "systemctl", args: ["daemon-reload"] },
      { cmd: "systemctl", args: ["enable", "--now", "scanx-worker"] },
    ]);
    const st = await runService("status", args({ platform: "systemd" }), deps("linux", calls));
    expect(st.exitCode).toBe(0);
    expect(calls.at(-1)).toEqual({ cmd: "systemctl", args: ["status", "--no-pager", "scanx-worker"] });
    await runService("stop", args({ platform: "systemd" }), deps("linux", calls));
    expect(calls.at(-1)).toEqual({ cmd: "systemctl", args: ["stop", "scanx-worker"] });
  });

  it("windows install copies the WinSW exe beside the XML and runs its install", async () => {
    const calls: Call[] = [];
    const out = mkdtempSync(join(tmpdir(), "scanx-svc-out-"));
    const winsw = join(mkdtempSync(join(tmpdir(), "scanx-winsw-")), "WinSW-x64.exe");
    writeFileSync(winsw, "fake exe");
    const r = await runService("install", args({ platform: "windows", out, winsw, envFile: "C:\\scanx\\worker.env" }), deps("win32", calls));
    expect(r.exitCode).toBe(0);
    expect(readFileSync(join(out, "scanx-worker.exe"), "utf8")).toBe("fake exe");
    expect(readFileSync(join(out, "scanx-worker.xml"), "utf8")).toContain("--env-file");
    expect(calls).toEqual([{ cmd: join(out, "scanx-worker.exe"), args: ["install"] }]);
    await runService("start", args({ platform: "windows", out }), deps("win32", calls));
    expect(calls.at(-1)).toEqual({ cmd: join(out, "scanx-worker.exe"), args: ["start"] });
  });

  it("windows install without --user warns that the service would run as LocalSystem", async () => {
    const out = mkdtempSync(join(tmpdir(), "scanx-svc-out-"));
    const r = await runService("install", args({ platform: "windows", out, dryRun: true }), deps("win32", []));
    expect(r.exitCode).toBe(0);
    expect(r.output).toMatch(/warning: .*LocalSystem.*--user/);
    const withUser = await runService("install", args({ platform: "windows", out, dryRun: true, user: "CORP\\svc-scanx" }), deps("win32", []));
    expect(withUser.output).not.toMatch(/LocalSystem/);
  });

  it("windows install needs the WinSW exe", async () => {
    const r = await runService("install", args({ platform: "windows" }), deps("win32", []));
    expect(r.exitCode).toBe(1);
    expect(r.output).toMatch(/--winsw/);
  });

  it("docker install writes Dockerfile, compose and .env.example into --out", async () => {
    const out = mkdtempSync(join(tmpdir(), "scanx-svc-out-"));
    const r = await runService("install", args({ platform: "docker", out, concurrency: 3 }), deps("win32", []));
    expect(r.exitCode).toBe(0);
    expect(readdirSync(out).sort()).toEqual([".env.example", "Dockerfile", "docker-compose.yml"]);
    expect(readFileSync(join(out, "docker-compose.yml"), "utf8")).toContain('"--concurrency", "3"');
    expect(existsSync(join(out, ".env"))).toBe(false);
    expect((await runService("start", args({ platform: "docker" }), deps("win32", []))).output).toMatch(/docker compose/);
  });

  it("docker install publishes queue.listenPort when --listen is not given", async () => {
    const workdir = mkdtempSync(join(tmpdir(), "scanx-svc-wd-"));
    writeFileSync(join(workdir, "scanx.yaml"), "queue:\n  listenPort: 8099\n");
    const out = mkdtempSync(join(tmpdir(), "scanx-svc-out-"));
    expect((await runService("install", args({ platform: "docker", workdir, out }), deps("win32", []))).exitCode).toBe(0);
    expect(readFileSync(join(out, "docker-compose.yml"), "utf8")).toContain('"127.0.0.1:8099:8099"');
  });

  it("systemd ReadWritePaths adds a queue.workDir that merely shares the worker directory's name prefix", async () => {
    const base = mkdtempSync(join(tmpdir(), "scanx-svc-rw-"));
    const workdir = join(base, "scanx");
    const work = join(base, "scanx-work");
    mkdirSync(workdir);
    writeFileSync(join(workdir, "scanx.yaml"), `queue:\n  workDir: '${work.replace(/\\/g, "/")}'\n`);
    const out = mkdtempSync(join(tmpdir(), "scanx-svc-out-"));
    const r = await runService("install", args({ platform: "systemd", workdir, out, dryRun: true }), deps("linux", []));
    expect(r.exitCode).toBe(0);
    const unit = readFileSync(join(out, "scanx-worker.service"), "utf8");
    // systemd quoting (these are host paths; on Windows they contain backslashes).
    const paths = (u: string) => [...(/^ReadWritePaths=(.*)$/m.exec(u)![1]!).matchAll(/"((?:[^"\\]|\\.)*)"|(\S+)/g)]
      .map((m) => (m[1] !== undefined ? m[1].replace(/\\(.)/g, "$1") : m[2]!));
    expect(paths(unit)).toEqual([workdir, resolve(work)]);
    // Inside the worker directory: not listed twice.
    writeFileSync(join(workdir, "scanx.yaml"), "queue:\n  workDir: .scanx-work\n");
    await runService("install", args({ platform: "systemd", workdir, out, dryRun: true }), deps("linux", []));
    expect(paths(readFileSync(join(out, "scanx-worker.service"), "utf8"))).toEqual([workdir]);
  });

  it("rejects an unsafe service name", async () => {
    const r = await runService("install", args({ platform: "systemd", name: "../evil", dryRun: true }), deps("linux", []));
    expect(r.exitCode).toBe(1);
    expect(r.output).toMatch(/--name/);
  });
});
