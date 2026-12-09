import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runScanWith } from "@scanx-sec/cli";
import { historyFailureNote } from "../src/history-hook.js";

const err = (message: string, code?: string) => Object.assign(new Error(message), code ? { code } : {});
const local = { explicit: false, describe: "localhost:5432/postgres" };
const explicit = { explicit: true, describe: "postgres://u:***@db/x" };

describe("historyFailureNote", () => {
  it("an unreachable default database is one short note", () => {
    for (const e of [
      err("connect ECONNREFUSED 127.0.0.1:5432", "ECONNREFUSED"),
      err("getaddrinfo ENOTFOUND nohost", "ENOTFOUND"),
      err("connect ETIMEDOUT 10.0.0.1:5432", "ETIMEDOUT"),
      err("connect EHOSTUNREACH 10.0.0.1:5432", "EHOSTUNREACH"),
      err("Connection terminated due to connection timeout"),
      Object.assign(new AggregateError([err("a", "ECONNREFUSED"), err("b", "ECONNREFUSED")], "")),
    ]) {
      expect(historyFailureNote(local, e)).toBe("scan history: not recorded (no database at localhost:5432/postgres)");
    }
  });
  it("any other failure of the default connection shows the (masked) reason", () => {
    const auth = err('password authentication failed for user "postgres" postgres://postgres:s3cr3t@localhost/x', "28P01");
    const note = historyFailureNote(local, auth);
    expect(note).toMatch(/^scan history: not recorded to localhost:5432\/postgres: password authentication failed/);
    expect(note).not.toContain("s3cr3t");
    expect(historyFailureNote(local, err("permission denied for schema scanx", "42501"))).toMatch(/permission denied/);
    expect(historyFailureNote(local, err("history database schema v9 is newer than this scanx"))).toMatch(/schema v9/);
  });
  it("an explicit connection always shows the masked reason", () => {
    expect(historyFailureNote(explicit, err("connect ECONNREFUSED 127.0.0.1:1", "ECONNREFUSED")))
      .toBe("scan history: not recorded to postgres://u:***@db/x: connect ECONNREFUSED 127.0.0.1:1");
  });
});

describe("a faulting afterReport hook", () => {
  it("becomes a stderr line with any connection password masked", async () => {
    const root = mkdtempSync(join(tmpdir(), "scanx-hook-fault-"));
    const r = await runScanWith([], { rootDir: root, format: "json" }, [], {
      afterReport: async () => { throw new Error("boom at postgres://u:s3cr3t-pw@db.example/x"); },
    });
    expect(r.stderr).toEqual(["scan history: boom at postgres://u:***@db.example/x"]);
  });
});
