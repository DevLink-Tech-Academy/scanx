import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { AnswersPrompter, SetupCancelled, TtyPrompter } from "../src/setup/prompt.js";

/** A prompter over in-memory streams; `typed` is fed as keystrokes, everything written is captured. */
function tty(terminal = true) {
  const input = new PassThrough();
  const output = new PassThrough();
  let shown = "";
  output.on("data", (c: Buffer) => { shown += c.toString("utf8"); });
  const p = new TtyPrompter(input, output, { terminal });
  const type = (s: string) => setTimeout(() => input.write(s), 5);
  return { p, input, type, shown: () => shown };
}

describe("TtyPrompter", () => {
  it("shows the default in brackets and returns it on Enter", async () => {
    const t = tty();
    t.type("\r");
    expect(await t.p.text({ key: "db.host", question: "Database host", default: "localhost" })).toBe("localhost");
    expect(t.shown()).toContain("Database host [localhost]: ");
    t.p.close();
  });

  it("re-asks until the answer is valid, naming the problem", async () => {
    const t = tty();
    t.type("abc\r");
    setTimeout(() => t.input.write("5432\r"), 30);
    const v = await t.p.text({ key: "db.port", question: "Port", default: "5432", validate: (s) => (/^\d+$/.test(s) ? null : "a number") });
    expect(v).toBe("5432");
    expect(t.shown()).toContain("a number");
    t.p.close();
  });

  it("hidden input: the typed secret is never written to the output", async () => {
    const t = tty();
    t.type("Sup3r-Secret!\r");
    expect(await t.p.secret({ key: "smtp.password", question: "SMTP password" })).toBe("Sup3r-Secret!");
    expect(t.shown()).toContain("SMTP password: ");
    expect(t.shown()).not.toContain("Sup3r");
    // Normal echo comes back afterwards.
    t.type("visible\r");
    expect(await t.p.text({ key: "x", question: "Next" })).toBe("visible");
    expect(t.shown()).toContain("visible");
    t.p.close();
  });

  it("a secret that is already set is kept on Enter and never shown", async () => {
    const t = tty();
    t.type("\r");
    expect(await t.p.secret({ key: "k", question: "Token", current: "old-token-value" })).toBe("old-token-value");
    expect(t.shown()).toContain("(set — press Enter to keep)");
    expect(t.shown()).not.toContain("old-token-value");
    t.p.close();
  });

  it("Ctrl-C cancels the wizard", async () => {
    const t = tty();
    t.type("par\x03");
    await expect(t.p.text({ key: "x", question: "Host" })).rejects.toBeInstanceOf(SetupCancelled);
    t.p.close();
  });

  it("Ctrl-C during hidden input cancels too", async () => {
    const t = tty();
    t.type("sec\x03");
    await expect(t.p.secret({ key: "x", question: "Password" })).rejects.toBeInstanceOf(SetupCancelled);
    t.p.close();
  });

  it("end of input (a closed pipe) cancels instead of hanging", async () => {
    const t = tty(false);
    setTimeout(() => t.input.end(), 5);
    await expect(t.p.text({ key: "x", question: "Host" })).rejects.toBeInstanceOf(SetupCancelled);
    t.p.close();
  });

  it("confirm, choice and list", async () => {
    const t = tty();
    t.type("\r");
    expect(await t.p.confirm({ key: "a", question: "Create roles now?", default: true })).toBe(true);
    t.type("n\r");
    expect(await t.p.confirm({ key: "b", question: "Send?", default: true })).toBe(false);
    t.type("docker\r");
    expect(await t.p.choice({ key: "platform", question: "Platform", options: ["systemd", "windows", "docker"] as const, default: "systemd" })).toBe("docker");
    t.type("acme, beta ,\r");
    expect(await t.p.list({ key: "orgs", question: "GitHub orgs", default: [] })).toEqual(["acme", "beta"]);
    t.type("-\r");
    expect(await t.p.list({ key: "orgs", question: "GitHub orgs", default: ["acme"] })).toEqual([]);
    expect(t.shown()).toContain("[Y/n]");
    expect(t.shown()).toContain("(systemd/windows/docker) [systemd]");
    t.p.close();
  });
});

describe("AnswersPrompter", () => {
  const lines: string[] = [];
  const p = (answers: Record<string, unknown>, env: Record<string, string | undefined> = {}) => new AnswersPrompter(answers, env, (l) => lines.push(l));

  it("reads nested or dotted keys; missing ones take the default", async () => {
    const a = p({ db: { host: "db.internal", port: 6543 }, "smtp.host": "mail.example" });
    expect(await a.text({ key: "db.host", question: "" })).toBe("db.internal");
    expect(await a.text({ key: "db.port", question: "" })).toBe("6543");
    expect(await a.text({ key: "smtp.host", question: "" })).toBe("mail.example");
    expect(await a.text({ key: "db.schema", question: "", default: "scanx" })).toBe("scanx");
  });

  it("a missing required answer or an invalid one is an error naming the key", async () => {
    await expect(p({}).text({ key: "db.host", question: "" })).rejects.toThrow(/db\.host/);
    await expect(p({ db: { port: "x" } }).text({ key: "db.port", question: "", validate: () => "a number" })).rejects.toThrow(/db\.port: a number/);
    await expect(p({ platform: "bsd" }).choice({ key: "platform", question: "", options: ["systemd", "windows"] as const, default: "systemd" }))
      .rejects.toThrow(/platform/);
  });

  it("secrets come from the file or the named environment variable; the current value otherwise", async () => {
    expect(await p({}, { SCANX_SMTP_PASSWORD: "from-env" }).secret({ key: "smtp.password", question: "", envVar: "SCANX_SMTP_PASSWORD" })).toBe("from-env");
    expect(await p({ smtp: { password: "from-file" } }, { SCANX_SMTP_PASSWORD: "from-env" }).secret({ key: "smtp.password", question: "", envVar: "SCANX_SMTP_PASSWORD" })).toBe("from-file");
    expect(await p({}).secret({ key: "smtp.password", question: "", current: "kept" })).toBe("kept");
    await expect(p({}).secret({ key: "db.ownerPassword", question: "", required: true })).rejects.toThrow(/db\.ownerPassword/);
  });

  it("confirm and list accept JSON or text forms", async () => {
    expect(await p({ go: "yes" }).confirm({ key: "go", question: "", default: false })).toBe(true);
    expect(await p({ go: false }).confirm({ key: "go", question: "", default: true })).toBe(false);
    expect(await p({}).confirm({ key: "go", question: "", default: true })).toBe(true);
    expect(await p({ orgs: "a, b" }).list({ key: "orgs", question: "", default: [] })).toEqual(["a", "b"]);
    expect(await p({ orgs: ["a"] }).list({ key: "orgs", question: "", default: [] })).toEqual(["a"]);
  });
});
