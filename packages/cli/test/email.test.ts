import { describe, expect, it } from "vitest";
import type { Finding } from "@scanx-sec/core";
import type { ScanReport } from "@scanx-sec/reporters";
import { maskSecret, reportEmail, reportRecipient, resolveMailSettings, skippedBy } from "../src/email.js";

const env = {
  SCANX_SMTP_HOST: "smtp.example.test", SCANX_SMTP_PORT: "587", SCANX_SMTP_USER: "relay-user",
  SCANX_SMTP_PASSWORD: "s3cret-pass", SCANX_SMTP_FROM: "Support@example.test",
};

describe("resolveMailSettings", () => {
  it("reads host, port, user, password and sender from the environment; TLS required by default", () => {
    expect(resolveMailSettings(env)).toEqual({ settings: {
      host: "smtp.example.test", port: 587, user: "relay-user", password: "s3cret-pass", from: "Support@example.test", requireTls: true,
    } });
  });
  it("defaults the port to 587 and allows a relay without login", () => {
    const r = resolveMailSettings({ SCANX_SMTP_HOST: "relay", SCANX_SMTP_FROM: "a@b.test" });
    expect(r).toEqual({ settings: { host: "relay", port: 587, from: "a@b.test", requireTls: true } });
  });
  it("SCANX_SMTP_TLS=off allows a plain-text local relay", () => {
    const r = resolveMailSettings({ ...env, SCANX_SMTP_TLS: "off" });
    expect("settings" in r && r.settings.requireTls).toBe(false);
  });
  it("names every missing variable", () => {
    expect(resolveMailSettings({})).toEqual({ error: "SMTP is not configured: set SCANX_SMTP_HOST, SCANX_SMTP_FROM" });
  });
  it("rejects a bad port, a user without a password, and an unknown TLS mode", () => {
    expect(resolveMailSettings({ ...env, SCANX_SMTP_PORT: "abc" })).toEqual({ error: "SCANX_SMTP_PORT must be a port number (1-65535)" });
    const { SCANX_SMTP_PASSWORD: _p, ...noPass } = env;
    expect(resolveMailSettings(noPass)).toEqual({ error: "SCANX_SMTP_USER is set but SCANX_SMTP_PASSWORD is not" });
    expect(resolveMailSettings({ ...env, SCANX_SMTP_TLS: "maybe" })).toEqual({ error: "SCANX_SMTP_TLS must be 'require' or 'off'" });
  });
});

describe("skippedBy", () => {
  const patterns = ["noreply@*", "no-reply@*", "*@users.noreply.github.com"];
  it("matches no-reply addresses case-insensitively (bots' and GitHub's)", () => {
    expect(skippedBy("noreply@example.com", patterns)).toBe("noreply@*");
    expect(skippedBy("NoReply@GitHub.com", patterns)).toBe("noreply@*");
    expect(skippedBy("12345+ada@users.noreply.github.com", patterns)).toBe("*@users.noreply.github.com");
  });
  it("lets a real address through, and treats pattern characters other than * literally", () => {
    expect(skippedBy("ada@example.test", patterns)).toBeNull();
    expect(skippedBy("axb@example.test", ["a.b@example.test"])).toBeNull();
  });
});

describe("reportRecipient", () => {
  const skipRecipients = ["noreply@*", "*@users.noreply.github.com"];
  const pick = (committerEmail: string | null, authorEmail: string | null, explicitTo?: string) =>
    reportRecipient({ committerEmail, authorEmail, skipRecipients, ...(explicitTo ? { explicitTo } : {}) });
  it("--email-to wins, even over a real committer", () => {
    expect(pick("ada@x.test", "bob@x.test", "lead@x.test")).toEqual({ to: "lead@x.test" });
  });
  it("the committer, unless a no-reply address", () => {
    expect(pick("ada@x.test", "bob@x.test")).toEqual({ to: "ada@x.test" });
  });
  it("a no-reply committer (GitHub web UI merge) falls back to the author", () => {
    expect(pick("noreply@github.com", "bob@x.test")).toEqual({ to: "bob@x.test" });
    expect(pick(null, "bob@x.test")).toEqual({ to: "bob@x.test" });
  });
  it("both no-reply: skipped, naming both", () => {
    expect(pick("noreply@github.com", "1+bob@users.noreply.github.com")).toEqual({
      reason: "committer noreply@github.com is a no-reply address (matches 'noreply@*') and so is author "
        + "1+bob@users.noreply.github.com (matches '*@users.noreply.github.com'); use --email-to <address>",
    });
    expect(pick("noreply@github.com", null)).toEqual({
      reason: "committer noreply@github.com is a no-reply address (matches 'noreply@*'); use --email-to <address>",
    });
    expect(pick(null, null)).toEqual({ reason: "the scanned commit has no committer email (use --email-to <address>)" });
  });
});

describe("maskSecret", () => {
  it("replaces every occurrence of the password", () => {
    expect(maskSecret("535 auth failed for s3cret-pass (s3cret-pass)", "s3cret-pass")).toBe("535 auth failed for *** (***)");
    expect(maskSecret("no password", undefined)).toBe("no password");
  });
});

describe("reportEmail", () => {
  const f = (severity: Finding["severity"], n: number): Finding => ({
    ruleId: "r", analyzer: "sast", severity, message: "m", file: "a.ts", startLine: n, endLine: n, fingerprint: String(n),
  });
  const report: ScanReport = {
    findings: [f("critical", 1), f("high", 2), f("high", 3)],
    summary: { filesScanned: 10, filesSkipped: 0, filesErrored: 0, durationMs: 1000, warnings: [], analyzerStatus: { sast: "ok" } },
    stats: { suppressed: 0, baselined: 0, deduped: 0, disabledByConfig: 0 },
    failed: true, failOn: "high", degraded: false, exitCode: 1,
  };
  const meta = {
    project: "github.com/org/app", branch: "main", commit: "da7bc0b92aef2dc7", committer: "ada@example.test",
    scannedAt: new Date("2026-09-29T11:23:05Z"), scanxVersion: "0.1.0",
  };
  it("subject names the project, branch, commit and result", () => {
    expect(reportEmail(report, meta, "app-scan-report.pdf").subject).toBe("scanx scan report: github.com/org/app (main @ da7bc0b9) - Failed");
  });
  it("body summarises the result and totals and points at the attachment", () => {
    const { text } = reportEmail(report, meta, "app-scan-report.pdf");
    expect(text).toContain("Result: Failed (findings at or above High)");
    expect(text).toContain("Findings: 3 (Critical 1, High 2, Medium 0, Low 0, Information 0)");
    expect(text).toContain("Scanned: Tuesday, September 29, 2026 11:23:05 AM UTC");
    expect(text).toContain("Attached: app-scan-report.pdf (report) and app-scan-report.json (scanx JSON, machine-readable)");
    expect(text).not.toContain("New since previous scan");
  });
  it("includes new / fixed counts when scan history knows the previous scan", () => {
    const { text } = reportEmail(report, { ...meta, status: { previousScanId: 7, newFingerprints: ["2"], fixed: [f("low", 9)] } }, "x.pdf");
    expect(text).toContain("New since previous scan: 1, fixed: 1");
  });
  it("new-only: the subject counts the new findings and the body lists them first, most severe first", () => {
    const low = { ...f("low", 4), ruleId: "js.low", file: "b.ts" };
    const { subject, text } = reportEmail(report, meta, "x.pdf", [low, f("critical", 1)]);
    expect(subject).toBe("scanx: 2 new findings in github.com/org/app (main @ da7bc0b9)");
    const lines = text.split("\n");
    const head = lines.indexOf("New findings (2):");
    expect(head).toBeGreaterThanOrEqual(0);
    expect(lines.slice(head + 1, head + 3)).toEqual(["  CRITICAL r a.ts:1", "  LOW js.low b.ts:4"]);
    expect(head).toBeLessThan(lines.findIndex((l) => l.startsWith("Findings: 3")));
  });
  it("new-only: one new finding is singular; no branch / commit leaves the parentheses out", () => {
    expect(reportEmail(report, { ...meta, branch: undefined, commit: undefined }, "x.pdf", [f("high", 2)]).subject)
      .toBe("scanx: 1 new finding in github.com/org/app");
  });
});
