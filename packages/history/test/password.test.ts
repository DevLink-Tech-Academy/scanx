import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { pgConfig, resolvePgPassword } from "@scanx-sec/history";

const params = { host: "db.internal", port: 5433, database: "scans", user: "scanx" };
let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "scanx-pgpass-"));
  vi.stubEnv("PGPASSWORD", undefined);
  delete process.env.PGPASSWORD;
  vi.stubEnv("PGPASSFILE", join(dir, "missing"));
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(dir, { recursive: true, force: true });
});

function passFile(lines: string): void {
  const f = join(dir, "pgpass");
  writeFileSync(f, lines);
  chmodSync(f, 0o600);
  vi.stubEnv("PGPASSFILE", f);
}

/** Runs the password step pg runs on an auth request — no server needed. */
async function clientPassword(config: pg.ClientConfig): Promise<unknown> {
  const c = new pg.Client(config) as unknown as { _getPassword(cb: () => void): void; password: unknown };
  await new Promise<void>((r) => c._getPassword(r));
  return c.password;
}

describe("resolvePgPassword", () => {
  it("PGPASSWORD first", async () => {
    vi.stubEnv("PGPASSWORD", "from-env");
    passFile("*:*:*:*:from-file\n");
    expect(await resolvePgPassword(params)).toBe("from-env");
  });
  it("then the pgpass file named by PGPASSFILE, matched on host/port/database/user", async () => {
    passFile("other:5433:scans:scanx:wrong\ndb.internal:5433:scans:scanx:from-file\n");
    expect(await resolvePgPassword(params)).toBe("from-file");
  });
  it("an empty PGPASSWORD disables the pgpass file, as in pg", async () => {
    vi.stubEnv("PGPASSWORD", "");
    passFile("*:*:*:*:from-file\n");
    expect(await resolvePgPassword(params)).toBeUndefined();
  });
  it("none: undefined", async () => {
    expect(await resolvePgPassword(params)).toBeUndefined();
  });
});

describe("pgConfig", () => {
  it("leaves a URL that carries a password alone (the URL password wins)", () => {
    passFile("*:*:*:*:from-file\n");
    expect(pgConfig({ connectionString: "postgres://u:pw@h:5432/d" })).toEqual({ connectionString: "postgres://u:pw@h:5432/d" });
  });
  it("a URL it cannot parse is handed to pg unchanged (the error stays pg's, at connect time)", () => {
    expect(pgConfig({ connectionString: "postgres://u@h/%E0%A4%A" })).toEqual({ connectionString: "postgres://u@h/%E0%A4%A" });
  });
  it("a password-free URL or host/port/database gets the password resolver", async () => {
    passFile("*:*:*:*:from-file\n");
    expect(await clientPassword(pgConfig({ connectionString: "postgres://scanx@db.internal:5433/scans?application_name=x" }))).toBe("from-file");
    expect(await clientPassword({ ...pgConfig({ host: "db.internal", port: 5433, database: "scans" }), user: "scanx" })).toBe("from-file");
    const c = pgConfig({ connectionString: "postgres://scanx@db.internal:5433/scans" }) as Record<string, unknown>;
    expect(c).toMatchObject({ user: "scanx", host: "db.internal", database: "scans" });
  });
  // Order matters: pg's deprecation notice fires once per process, so the control runs last.
  it("never takes pg's deprecated pgpass path", async () => {
    passFile("*:*:*:*:from-file\n");
    const warnings: string[] = [];
    const on = (w: Error) => warnings.push(`${w.name}: ${w.message}`);
    process.on("warning", on);
    try {
      expect(await clientPassword(pgConfig({ connectionString: "postgres://scanx@db.internal:5433/scans" }))).toBe("from-file");
      await new Promise((r) => setImmediate(r));
      expect(warnings.filter((w) => w.includes("DeprecationWarning"))).toEqual([]);
      // Control: the plain config does take it (so the assertion above can fail).
      expect(await clientPassword({ connectionString: "postgres://scanx@db.internal:5433/scans" })).toBe("from-file");
      await new Promise((r) => setImmediate(r));
      expect(warnings.some((w) => w.includes("pgpass support is deprecated"))).toBe(true);
    } finally {
      process.off("warning", on);
    }
  });
});
