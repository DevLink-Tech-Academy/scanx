import { describe, expect, it } from "vitest";
import {
  activeTriage, approveTriage, findingForTriage, listTriage, migrate, recordScan, revokeTriage, samePerson, setTriage,
  TriageRuleError, validateTriage, type Db, type NewTriage,
} from "@scanx-sec/history";
import { describeDb, freshDb } from "./pg-harness.js";
import { sampleIdentity, sampleMeta, sampleReport } from "./fixtures.js";

const DAY = 86_400_000;
const now = new Date("2026-09-30T12:00:00Z");
const base: NewTriage = {
  projectKey: "github.com/org/app", fingerprint: "f1", ruleId: "js.xss", state: "false_positive",
  reason: "sanitised by the template engine", severity: "high", decidedBy: "ada@example.test", source: "cli",
};

describe("validateTriage (pure rules)", () => {
  it("accepts a false positive with a real reason and no expiry", () => {
    expect(validateTriage(base, now, 90)).toBeNull();
  });

  it("refuses a reason shorter than 10 characters once trimmed", () => {
    expect(validateTriage({ ...base, reason: "   too short    " }, now, 90)).toMatch(/reason/);
    expect(validateTriage({ ...base, reason: "0123456789" }, now, 90)).toBeNull();
  });

  it("refuses an empty decider", () => {
    expect(validateTriage({ ...base, decidedBy: "  " }, now, 90)).toMatch(/who decided/);
  });

  it("a false positive has no expiry", () => {
    expect(validateTriage({ ...base, expiresAt: new Date(now.getTime() + DAY) }, now, 90)).toMatch(/expir/);
  });

  it("an accepted risk needs an expiry in the future, at most maxAcceptDays ahead", () => {
    const ar = { ...base, state: "accepted_risk" as const };
    expect(validateTriage(ar, now, 90)).toMatch(/expir/);
    expect(validateTriage({ ...ar, expiresAt: new Date(now.getTime() - 1) }, now, 90)).toMatch(/future/);
    expect(validateTriage({ ...ar, expiresAt: new Date(now.getTime() + 90 * DAY) }, now, 90)).toBeNull();
    expect(validateTriage({ ...ar, expiresAt: new Date(now.getTime() + 90 * DAY + 1) }, now, 90)).toMatch(/90 days/);
  });

  it("samePerson ignores case and surrounding space", () => {
    expect(samePerson("Ada@Example.test ", "ada@example.test")).toBe(true);
    expect(samePerson("ada@example.test", "bob@example.test")).toBe(false);
  });
});

async function withDb(fn: (db: Db) => Promise<void>): Promise<void> {
  const { db, drop } = await freshDb();
  try {
    await migrate(db);
    await fn(db);
  } finally {
    await drop();
  }
}
const opts = { maxAcceptDays: 90 };
const inDays = (n: number) => new Date(Date.now() + n * DAY);

describeDb("triage rules (PostgreSQL)", () => {
  it("a non-critical decision is active at once and suppresses", async () => withDb(async (db) => {
    const t = await setTriage(db, base, opts);
    expect(t).toMatchObject({ status: "active", state: "false_positive", decidedBy: "ada@example.test", source: "cli", expiresAt: null });
    expect(await activeTriage(db, base.projectKey)).toEqual(new Map([["f1", "false_positive"]]));
    expect(await activeTriage(db, "other/project")).toEqual(new Map());
  }));

  it("a critical decision waits for a second person and does not suppress meanwhile", async () => withDb(async (db) => {
    const t = await setTriage(db, { ...base, severity: "critical" }, opts);
    expect(t.status).toBe("pending_approval");
    expect(await activeTriage(db, base.projectKey)).toEqual(new Map());
    const a = await approveTriage(db, t.id, "bob@example.test");
    expect(a).toMatchObject({ status: "active", approvedBy: "bob@example.test" });
    expect(a.approvedAt).not.toBeNull();
    expect((await activeTriage(db, base.projectKey)).get("f1")).toBe("false_positive");
  }));

  it("approver must differ ignoring case and surrounding space", async () => withDb(async (db) => {
    const t = await setTriage(db, { ...base, severity: "critical" }, opts);
    await expect(approveTriage(db, t.id, " ADA@example.test ")).rejects.toBeInstanceOf(TriageRuleError);
    // The table refuses it too, for writers that skip triage.ts (a dashboard).
    await expect(db.pool.query(
      `UPDATE ${db.schema}.triage SET status = 'active', approved_by = upper(decided_by), approved_at = now() WHERE id = $1`, [t.id],
    )).rejects.toThrow(/triage_second_approver/);
    await expect(db.pool.query(`UPDATE ${db.schema}.triage SET status = 'active' WHERE id = $1`, [t.id]))
      .rejects.toThrow(/triage_critical_approved/);
  }));

  it("the table refuses person ids with surrounding whitespace of any kind (a direct SQL writer cannot pad around the approver rule)", async () => withDb(async (db) => {
    const t = await setTriage(db, { ...base, severity: "critical" }, opts);
    for (const pad of ["\n", "\t", "\r", " "]) {
      await expect(db.pool.query(
        `UPDATE ${db.schema}.triage SET status = 'active', approved_by = decided_by || $2, approved_at = now() WHERE id = $1`, [t.id, pad],
      ), JSON.stringify(pad)).rejects.toThrow(/triage_/);
    }
    await expect(db.pool.query(
      `INSERT INTO ${db.schema}.triage (project_key, fingerprint, rule_id, state, status, reason, severity, decided_by, source)
       VALUES ('p', 'f', 'r', 'false_positive', 'active', 'a long enough reason', 'high', E'ada\\t', 'sentinel')`,
    )).rejects.toThrow(/triage_person_ids_trimmed/);
    await expect(db.pool.query(
      `UPDATE ${db.schema}.triage SET status = 'revoked', revoked_by = E'bob\\n', revoked_at = now(), revoke_reason = 'a long enough reason' WHERE id = $1`, [t.id],
    )).rejects.toThrow(/triage_person_ids_trimmed/);
    // TS trims before storing.
    expect((await approveTriage(db, t.id, " bob\n")).approvedBy).toBe("bob");
  }));

  it("only a pending decision can be approved", async () => withDb(async (db) => {
    const t = await setTriage(db, base, opts);
    await expect(approveTriage(db, t.id, "bob@example.test")).rejects.toThrow(/not pending/);
    await expect(approveTriage(db, 999999, "bob@example.test")).rejects.toThrow(/no triage decision #999999/);
  }));

  it("one live decision per project and fingerprint", async () => withDb(async (db) => {
    const t = await setTriage(db, base, opts);
    await expect(setTriage(db, { ...base, state: "accepted_risk", expiresAt: inDays(10) }, opts))
      .rejects.toThrow(new RegExp(`#${t.id}`));
    // Same fingerprint in another project is independent.
    expect((await setTriage(db, { ...base, projectKey: "other/app" }, opts)).status).toBe("active");
  }));

  it("revoke keeps the row for audit, stops suppressing and frees the slot", async () => withDb(async (db) => {
    const t = await setTriage(db, base, opts);
    await expect(revokeTriage(db, t.id, { reason: "short", revokedBy: "bob@example.test" })).rejects.toBeInstanceOf(TriageRuleError);
    const r = await revokeTriage(db, t.id, { reason: "the sanitiser was removed", revokedBy: "bob@example.test" });
    expect(r).toMatchObject({ status: "revoked", revokedBy: "bob@example.test", revokeReason: "the sanitiser was removed" });
    expect(await activeTriage(db, base.projectKey)).toEqual(new Map());
    await expect(revokeTriage(db, t.id, { reason: "the sanitiser was removed", revokedBy: "bob@example.test" })).rejects.toThrow(/already revoked/);
    expect((await setTriage(db, base, opts)).status).toBe("active");
    expect((await listTriage(db, { projectKey: base.projectKey })).map((x) => x.status).sort()).toEqual(["active", "revoked"]);
  }));

  it("an expired decision no longer suppresses and a new one can be set", async () => withDb(async (db) => {
    const t = await setTriage(db, { ...base, state: "accepted_risk", expiresAt: inDays(10) }, opts);
    expect((await activeTriage(db, base.projectKey)).get("f1")).toBe("accepted_risk");
    // Time passes: the stored row still says active, but it has expired.
    await db.pool.query(`UPDATE ${db.schema}.triage SET decided_at = now() - interval '20 days', expires_at = now() - interval '1 day' WHERE id = $1`, [t.id]);
    expect(await activeTriage(db, base.projectKey)).toEqual(new Map());
    expect((await listTriage(db, { projectKey: base.projectKey }))[0]!.status).toBe("expired");
    expect((await listTriage(db, { status: "expired" })).map((x) => x.id)).toEqual([t.id]);
    expect(await listTriage(db, { status: "active" })).toEqual([]);
    const again = await setTriage(db, { ...base, state: "accepted_risk", expiresAt: inDays(30) }, opts);
    expect(again.status).toBe("active");
    const stored = await db.pool.query(`SELECT status FROM ${db.schema}.triage WHERE id = $1`, [t.id]);
    expect(stored.rows[0].status).toBe("expired");
    await expect(revokeTriage(db, t.id, { reason: "no longer relevant here", revokedBy: "bob@example.test" })).rejects.toThrow(/expired/);
  }));

  it("the expiry cap uses triage.maxAcceptDays", async () => withDb(async (db) => {
    await expect(setTriage(db, { ...base, state: "accepted_risk", expiresAt: inDays(31) }, { maxAcceptDays: 30 }))
      .rejects.toThrow(/30 days/);
  }));

  it("findingForTriage reads the rule and severity of the latest recorded finding", async () => withDb(async (db) => {
    const report = sampleReport();
    await recordScan(db, report, sampleIdentity(), sampleMeta());
    const f = report.findings[0]!;
    expect(await findingForTriage(db, sampleIdentity().projectKey, f.fingerprint)).toEqual({ ruleId: f.ruleId, severity: f.severity });
    expect(await findingForTriage(db, sampleIdentity().projectKey, "nope")).toBeNull();
  }));
});
