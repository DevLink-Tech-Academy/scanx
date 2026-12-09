import { execFile } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, posix, relative, resolve, win32 } from "node:path";
import { loadConfig } from "@scanx-sec/core";

/**
 * Installing `scanx worker` as an OS service: WinSW (Windows), a systemd unit
 * (Linux) or Docker files. Generated files never contain a secret — the worker
 * reads those from its env file (`--env-file` / `EnvironmentFile=` / `.env`).
 */

/** Template defaults (not tunables of a scan): WinSW restart back-off and log rotation, systemd restart delay, the base image. */
const RESTART_DELAY_SEC = 10;
const RESET_FAILURE = "1 hour";
const LOG_ROLL_KB = 10240;
const LOG_KEEP_FILES = 8;
const NODE_IMAGE = "node:22-bookworm-slim";
const POSTGRES_IMAGE = "postgres:16";
/** Seconds a stopping service waits beyond queue.graceMs before it is killed. */
const STOP_MARGIN_SEC = 30;

export type ServicePlatform = "windows" | "systemd" | "docker";
export type ServiceCommand = "install" | "uninstall" | "start" | "stop" | "status";

interface WorkerCommand { concurrency?: number; listen?: number }

const xml = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
/** A quoted Windows argument: trailing backslashes are doubled, or `"D:\"` would escape its closing quote. */
const winArg = (s: string) => `"${s.replace(/(\\+)$/, "$1$1")}"`;
const unitArg = (s: string) => (/[\s"\\]/.test(s) ? `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : s);
const tuning = (o: WorkerCommand) => [
  ...(o.concurrency !== undefined ? ["--concurrency", String(o.concurrency)] : []),
  ...(o.listen !== undefined ? ["--listen", String(o.listen)] : []),
];

export interface WinswOptions extends WorkerCommand {
  name: string; nodePath: string; mainJs: string; workdir: string; envFile?: string; user?: string; stopTimeoutSec: number;
}

export function winswXml(o: WinswOptions): string {
  const args = [winArg(o.mainJs), "worker", "--path", winArg(o.workdir), ...(o.envFile ? ["--env-file", winArg(o.envFile)] : []), ...tuning(o)];
  const restart = `  <onfailure action="restart" delay="${RESTART_DELAY_SEC} sec"/>`;
  return [
    "<!-- scanx worker service (WinSW), written by `scanx service install`. No secrets here: the worker reads them from its env file. -->",
    "<service>",
    `  <id>${xml(o.name)}</id>`,
    `  <name>${xml(o.name)}</name>`,
    "  <description>scanx scan queue worker</description>",
    `  <executable>${xml(o.nodePath)}</executable>`,
    `  <arguments>${xml(args.join(" "))}</arguments>`,
    `  <workingdirectory>${xml(o.workdir)}</workingdirectory>`,
    "  <startmode>Automatic</startmode>",
    "  <delayedAutoStart>true</delayedAutoStart>",
    restart, restart, restart,
    `  <resetfailure>${RESET_FAILURE}</resetfailure>`,
    `  <stoptimeout>${o.stopTimeoutSec} sec</stoptimeout>`,
    `  <logpath>${xml(win32.join(o.workdir, "logs"))}</logpath>`,
    '  <log mode="roll-by-size">',
    `    <sizeThreshold>${LOG_ROLL_KB}</sizeThreshold>`,
    `    <keepFiles>${LOG_KEEP_FILES}</keepFiles>`,
    "  </log>",
    ...(o.user ? [
      "  <serviceaccount>",
      `    <username>${xml(o.user)}</username>`,
      "    <allowservicelogon>true</allowservicelogon>",
      "  </serviceaccount>",
    ] : []),
    "</service>",
    "",
  ].join("\n");
}

export interface SystemdOptions extends WorkerCommand {
  name: string; nodePath: string; mainJs: string; workdir: string; envFile?: string; user: string;
  readWritePaths: string[]; stopTimeoutSec: number;
}

export function systemdUnit(o: SystemdOptions): string {
  const exec = [o.nodePath, o.mainJs, "worker", "--path", o.workdir, ...tuning(o)].map(unitArg).join(" ");
  return [
    "# scanx worker service (systemd), written by `scanx service install`.",
    "# No secrets here: they are read from the EnvironmentFile (mode 0600, readable by root only).",
    "[Unit]",
    `Description=scanx scan queue worker (${o.name})`,
    "Wants=network-online.target",
    "After=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    `User=${o.user}`,
    `WorkingDirectory=${unitArg(o.workdir)}`,
    ...(o.envFile ? [`EnvironmentFile=${unitArg(o.envFile)}`] : []),
    `ExecStart=${exec}`,
    "Restart=always",
    `RestartSec=${RESTART_DELAY_SEC}`,
    "KillSignal=SIGTERM",
    `TimeoutStopSec=${o.stopTimeoutSec}`,
    // The VM also hosts CI runners: files the worker creates are private, and the process is confined.
    "UMask=0077",
    "NoNewPrivileges=true",
    "ProtectSystem=strict",
    "ProtectHome=read-only",
    "PrivateTmp=true",
    "PrivateDevices=true",
    "ProtectKernelTunables=true",
    "ProtectKernelModules=true",
    "ProtectControlGroups=true",
    "RestrictSUIDSGID=true",
    "LockPersonality=true",
    "CapabilityBoundingSet=",
    `ReadWritePaths=${o.readWritePaths.map(unitArg).join(" ")}`,
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

export function dockerfile(): string {
  return [
    "# scanx worker image, built from the scanx repository root:",
    "#   docker build -f ci/docker/Dockerfile -t scanx-worker .",
    "# No secrets are baked in: the worker reads them from the environment (compose env_file).",
    `FROM ${NODE_IMAGE}`,
    "RUN apt-get update \\",
    " && apt-get install -y --no-install-recommends git ca-certificates \\",
    " && rm -rf /var/lib/apt/lists/*",
    "WORKDIR /opt/scanx",
    "COPY . .",
    "RUN npm ci && npx tsc -b",
    "RUN useradd --system --create-home --home-dir /var/lib/scanx scanx \\",
    " && mkdir -p /var/lib/scanx/.scanx-work \\",
    " && chown -R scanx:scanx /var/lib/scanx",
    "USER scanx",
    "WORKDIR /var/lib/scanx",
    'ENTRYPOINT ["node", "/opt/scanx/packages/cli/dist/main.js"]',
    'CMD ["worker", "--path", "/var/lib/scanx"]',
    "",
  ].join("\n");
}

export function dockerCompose(o: WorkerCommand & { context: string; stopTimeoutSec: number; published?: number; externalDb?: boolean }): string {
  const command = ["worker", "--path", "/var/lib/scanx", ...tuning(o)].map((a) => JSON.stringify(a)).join(", ");
  const port = o.listen ?? o.published;
  return [
    "# scanx worker (+ an optional PostgreSQL), written by `scanx service install --platform docker`.",
    "# Secrets live in .env (copy .env.example, fill it in, chmod 600) and never in this file.",
    "# The worker's scanx.yaml (queue.allowedRepos etc.) sits next to this file; with --listen,",
    "# set queue.listenHost: 0.0.0.0 there and publish the port on the host's internal address only.",
    ...(o.externalDb ? ["# The worker uses an existing database (SCANX_DB_URL in .env)."] : [
      "# To use an existing database instead, delete the postgres service and depends_on, and point",
      "# SCANX_DB_URL at it.",
    ]),
    "services:",
    "  worker:",
    "    build:",
    `      context: ${/[\s:#"'\\]/.test(o.context) ? JSON.stringify(o.context) : o.context}`,
    "      dockerfile: ci/docker/Dockerfile",
    "    image: scanx-worker",
    "    restart: always",
    `    command: [${command}]`,
    "    env_file: .env",
    `    stop_grace_period: ${o.stopTimeoutSec}s`,
    "    volumes:",
    "      # scanx.yaml must exist before `up` (it is never created as an empty directory).",
    "      - type: bind",
    "        source: ./scanx.yaml",
    "        target: /var/lib/scanx/scanx.yaml",
    "        read_only: true",
    "        bind:",
    "          create_host_path: false",
    "      - scanx-work:/var/lib/scanx/.scanx-work",
    ...(port !== undefined ? ["    ports:", `      - "127.0.0.1:${port}:${port}"`] : []),
    ...(o.externalDb ? ["volumes:", "  scanx-work:", ""] : [
    "    depends_on:",
    "      postgres:",
    "        condition: service_healthy",
    "  postgres:",
    `    image: ${POSTGRES_IMAGE}`,
    "    restart: always",
    "    # Only the database's own variables (interpolated from .env), not the worker's tokens.",
    "    environment:",
    "      POSTGRES_USER: ${POSTGRES_USER}",
    "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}",
    "      POSTGRES_DB: ${POSTGRES_DB}",
    "    volumes:",
    "      - scanx-db:/var/lib/postgresql/data",
    "    healthcheck:",
    '      test: ["CMD-SHELL", "pg_isready -U \\"$${POSTGRES_USER}\\" -d \\"$${POSTGRES_DB}\\""]',
    "      interval: 10s",
    "      timeout: 5s",
    "      retries: 10",
    "volumes:",
    "  scanx-work:",
    "  scanx-db:",
    "",
    ]),
  ].join("\n");
}

/** Placeholders only: the operator fills in the copy (`.env`), which is never generated. */
export function envExample(): string {
  return [
    "# scanx worker secrets. Copy to .env, replace every change-me, restrict it (chmod 600) and never commit it.",
    "# Database (the bundled postgres service reads POSTGRES_*; the worker reads SCANX_DB_URL).",
    "POSTGRES_USER=scanx",
    "POSTGRES_PASSWORD=change-me",
    "POSTGRES_DB=scanx",
    "SCANX_DB_URL=postgres://scanx:change-me@postgres:5432/scanx",
    "# Git read access: GitHub fine-grained token (Contents: read) / Azure DevOps PAT (Code: read).",
    "SCANX_GITHUB_TOKEN=change-me",
    "SCANX_AZDO_TOKEN=change-me",
    "# Report email (SMTP relay; port 2525 where 587 is blocked).",
    "SCANX_SMTP_HOST=smtp.example.com",
    "SCANX_SMTP_PORT=2525",
    "SCANX_SMTP_USER=change-me",
    "SCANX_SMTP_PASSWORD=change-me",
    "SCANX_SMTP_FROM=scanx@example.com",
    "# Webhook intake (worker --listen).",
    "SCANX_GITHUB_WEBHOOK_SECRET=change-me",
    "SCANX_AZDO_HOOK_USER=change-me",
    "SCANX_AZDO_HOOK_PASSWORD=change-me",
    "",
  ].join("\n");
}

export interface ServiceArgs extends WorkerCommand {
  platform: ServicePlatform;
  name: string;
  /** The worker's directory: its scanx.yaml, `--path`, and (by default) queue.workDir. */
  workdir: string;
  envFile?: string;
  /** Windows: the WinSW executable to copy beside the XML. */
  winsw?: string;
  user?: string;
  out?: string;
  dryRun: boolean;
  /** Docker: the worker uses an existing database (no bundled postgres service). */
  externalDb?: boolean;
  /** Docker: `.env` was already written (by `scanx setup`); do not tell anyone to copy .env.example over it. */
  envWritten?: boolean;
}

export interface ServiceDeps {
  hostPlatform: NodeJS.Platform;
  nodePath: string;
  /** The scanx CLI entry (`dist/main.js`). */
  mainJs: string;
  /** The scanx repository root (docker build context). */
  repoRoot: string;
  exec: (cmd: string, args: string[]) => Promise<{ stdout: string; stderr: string }>;
}

export interface ServiceResult { exitCode: 0 | 1 | 2; output: string }

export const SERVICE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const NAME = SERVICE_NAME;

/** ServiceDeps.exec for real: execFile (no shell); rejects with the program's stderr. */
export const execProgram: ServiceDeps["exec"] = (cmd, args) => new Promise((ok, fail) => {
  execFile(cmd, args, { windowsHide: true }, (err, stdout, stderr) => (err
    ? fail(new Error(`${cmd} ${args.join(" ")} failed: ${String(stderr).trim() || err.message}`))
    : ok({ stdout: String(stdout), stderr: String(stderr) })));
});
const SYSTEMD_DIR = "/etc/systemd/system";

class UsageError extends Error {}

/** `scanx service <cmd>`. */
export async function runService(cmd: ServiceCommand, a: ServiceArgs, d: ServiceDeps): Promise<ServiceResult> {
  try {
    return await service(cmd, a, d);
  } catch (err) {
    if (err instanceof UsageError) return { exitCode: 1, output: `scanx service: ${err.message}` };
    return { exitCode: 2, output: `scanx service: ${(err as Error)?.message ?? String(err)}` };
  }
}

async function service(cmd: ServiceCommand, a: ServiceArgs, d: ServiceDeps): Promise<ServiceResult> {
  if (!NAME.test(a.name)) throw new UsageError(`--name must be letters, digits, '.', '_' or '-' (got '${a.name}')`);
  if (a.concurrency !== undefined && !(Number.isSafeInteger(a.concurrency) && a.concurrency > 0)) {
    throw new UsageError("--concurrency must be a positive integer");
  }
  if (a.listen !== undefined && !(Number.isSafeInteger(a.listen) && a.listen > 0 && a.listen <= 65535)) {
    throw new UsageError("--listen must be a port number (1-65535)");
  }
  const workdir = resolve(a.workdir);
  const guard = (dry: boolean) => {
    if (dry) return;
    if (a.platform === "windows" && d.hostPlatform !== "win32") throw new UsageError("--platform windows installs only on Windows (use --dry-run to only write the files)");
    if (a.platform === "systemd" && d.hostPlatform !== "linux") throw new UsageError("--platform systemd installs only on Linux (use --dry-run to only write the files)");
  };
  const run = async (c: string, args: string[]) => {
    const r = await d.exec(c, args);
    return [r.stdout, r.stderr].map((s) => s.trim()).filter(Boolean).join("\n");
  };
  const winswExe = () => join(a.out ? resolve(a.out) : join(workdir, "service"), `${a.name}.exe`);

  if (cmd !== "install") {
    guard(false);
    if (a.platform === "docker") {
      throw new UsageError(`use docker compose in the folder with docker-compose.yml (up -d, down, ps, logs) for ${cmd}`);
    }
    if (a.platform === "windows") return { exitCode: 0, output: await run(winswExe(), [cmd]) };
    if (cmd === "uninstall") {
      const lines = [await run("systemctl", ["disable", "--now", a.name])];
      rmSync(join(a.out ? resolve(a.out) : SYSTEMD_DIR, `${a.name}.service`), { force: true });
      lines.push(await run("systemctl", ["daemon-reload"]));
      return { exitCode: 0, output: lines.filter(Boolean).join("\n") || `scanx service: ${a.name} removed` };
    }
    return { exitCode: 0, output: await run("systemctl", cmd === "status" ? ["status", "--no-pager", a.name] : [cmd, a.name]) };
  }

  guard(a.dryRun);
  const config = loadConfig(workdir);
  const stopTimeoutSec = Math.ceil(config.queue.graceMs / 1000) + STOP_MARGIN_SEC;
  const envFile = a.envFile ? resolve(a.envFile) : undefined;
  const common = { name: a.name, nodePath: d.nodePath, mainJs: d.mainJs, workdir, stopTimeoutSec,
    ...(a.concurrency !== undefined ? { concurrency: a.concurrency } : {}), ...(a.listen !== undefined ? { listen: a.listen } : {}) };
  let files: [string, string][];
  let outDir: string;
  if (a.platform === "windows") {
    if (!a.dryRun && !(a.winsw && existsSync(a.winsw))) {
      throw new UsageError("--winsw <path-to-WinSW.exe> is required (download WinSW from its GitHub releases; it is not bundled)");
    }
    outDir = a.out ? resolve(a.out) : join(workdir, "service");
    files = [[`${a.name}.xml`, winswXml({ ...common, ...(envFile ? { envFile } : {}), ...(a.user ? { user: a.user } : {}) })]];
  } else if (a.platform === "systemd") {
    outDir = a.out ? resolve(a.out) : SYSTEMD_DIR;
    const queueWork = resolve(workdir, config.queue.workDir);
    // Inside the worker directory only when the relative path does not climb out (a sibling such as
    // /srv/scanx-work merely shares the prefix of /srv/scanx).
    const rel = relative(workdir, queueWork);
    const inside = rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
    const rw = [workdir, ...(inside ? [] : [queueWork])];
    files = [[`${a.name}.service`, systemdUnit({ ...common, ...(envFile ? { envFile } : {}), user: a.user ?? "scanx", readWritePaths: rw })]];
  } else {
    outDir = a.out ? resolve(a.out) : join(workdir, "scanx-docker");
    files = [
      ["Dockerfile", dockerfile()],
      // The worker reads queue.listenPort itself; compose must still publish it.
      ["docker-compose.yml", dockerCompose({ ...common, context: d.repoRoot, ...(a.externalDb ? { externalDb: true } : {}),
        ...(a.listen === undefined && config.queue.listenPort !== undefined ? { published: config.queue.listenPort } : {}) })],
      [".env.example", envExample()],
    ];
  }

  const warnings = a.platform === "windows" && !a.user
    ? ["scanx service: warning: without --user the service runs as LocalSystem (full control of the machine); "
      + "use a dedicated account (gMSA / virtual account) with --user"]
    : [];
  if (a.dryRun && !a.out) {
    return { exitCode: 0, output: [...warnings, `scanx service: dry run, nothing written (would write to ${outDir})`,
      ...files.flatMap(([f, text]) => [`--- ${outDir === SYSTEMD_DIR ? posix.join(outDir, f) : join(outDir, f)}`, text])].join("\n") };
  }
  mkdirSync(outDir, { recursive: true });
  const written = files.map(([f, text]) => {
    const p = join(outDir, f);
    writeFileSync(p, text, "utf8");
    return p;
  });
  const lines = [...warnings, ...written.map((p) => `scanx service: wrote ${p}`)];
  if (a.dryRun) return { exitCode: 0, output: [...lines, "scanx service: dry run, no service installed"].join("\n") };

  if (a.platform === "windows") {
    const exe = join(outDir, `${a.name}.exe`);
    copyFileSync(a.winsw!, exe);
    lines.push(`scanx service: copied WinSW to ${exe}`, await run(exe, ["install"]));
    lines.push(`scanx service: installed; start it with scanx service start --platform windows --name ${a.name}${a.out ? ` --out ${outDir}` : ""}`);
  } else if (a.platform === "systemd") {
    lines.push(await run("systemctl", ["daemon-reload"]), await run("systemctl", ["enable", "--now", a.name]));
    lines.push(`scanx service: ${a.name} enabled and started`);
  } else if (a.envWritten) {
    lines.push(`scanx service: next: docker compose up -d --build in ${outDir} (its .env and scanx.yaml are in place)`);
  } else {
    lines.push(`scanx service: next: copy .env.example to .env and fill it in, put the worker's scanx.yaml in ${outDir},`
      + " then run docker compose up -d --build there");
  }
  return { exitCode: 0, output: lines.filter(Boolean).join("\n") };
}
