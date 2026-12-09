import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runScan } from "@scanx-sec/cli";

/**
 * A history database that accepts TCP connections and never answers: each
 * connect attempt costs history.connectTimeoutMs. Triage and recording must
 * share that cost — one attempt per scan, not one each.
 */
let server: Server;
let port: number;
let accepted = 0;
const sockets: Socket[] = [];

beforeAll(async () => {
  server = createServer((s) => { accepted++; sockets.push(s); s.on("error", () => {}); });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as AddressInfo).port;
});
afterAll(async () => {
  for (const s of sockets) s.destroy();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe("an unresponsive history database", { timeout: 60000 }, () => {
  it("is connected to once per scan (triage and recording share the failure) and noted once", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-blackhole-"));
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
    writeFileSync(join(root, "scanx.yaml"), "analyzers: [secrets]\nhistory:\n  connectTimeoutMs: 1000\n");
    accepted = 0;
    const r = await runScan({ rootDir: root, format: "json", env: { SCANX_DB_URL: `postgres://nobody@127.0.0.1:${port}/db` } });
    expect(r.exitCode).toBe(1);
    expect(JSON.parse(r.output).findings).toHaveLength(1);
    expect(r.stderr.filter((l) => l.startsWith("scan history:"))).toHaveLength(1);
    expect(accepted).toBe(1);
    const strict = await runScan({ rootDir: root, format: "json", requireHistory: true, env: { SCANX_DB_URL: `postgres://nobody@127.0.0.1:${port}/db` } });
    expect(strict.exitCode).toBe(2);
  });
});
