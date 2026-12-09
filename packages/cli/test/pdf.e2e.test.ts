import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import pg from "pg";
import { runScan } from "@scanx-sec/cli";
import { runHistory } from "../src/commands/history.js";

const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, stdio: "ignore" });

function repo(extraConfig = ""): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-pdf-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "a.ts"), 'const k = "AKIAQWERTYUIOPASDFGH";\n');
  writeFileSync(join(root, "scanx.yaml"), `analyzers: [secrets]\n${extraConfig}`);
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.name", "Ada Committer");
  git(root, "config", "user.email", "ada@example.test");
  git(root, "config", "commit.gpgsign", "false");
  git(root, "add", ".");
  git(root, "commit", "-q", "-m", "init");
  return root;
}

const isPdf = (path: string) => {
  const text = readFileSync(path).toString("latin1");
  return text.startsWith("%PDF-") && text.trimEnd().endsWith("%%EOF");
};

/** The text a PDF draws: every TJ array's hex strings joined, one line per TJ. */
function pdfText(path: string): string {
  const raw = readFileSync(path);
  const out: string[] = [];
  const latin = raw.toString("latin1");
  const re = /stream\r?\n/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(latin))) {
    const start = m.index + m[0].length;
    const end = latin.indexOf("endstream", start);
    let body: string;
    try { body = inflateSync(raw.subarray(start, end)).toString("latin1"); } catch { continue; }
    for (const tj of body.matchAll(/\[(.*?)\] TJ/g)) {
      out.push([...tj[1]!.matchAll(/<([0-9a-fA-F]*)>/g)].map((h) => Buffer.from(h[1]!, "hex").toString("latin1")).join(""));
    }
  }
  return out.join("\n");
}

describe("scan --format pdf", () => {
  it("writes the report to --output, prints where, and keeps the gate's exit code", async () => {
    const root = repo();
    const out = join(mkdtempSync(join(tmpdir(), "scanx-pdf-out-")), "report.pdf");
    const r = await runScan({ rootDir: root, format: "pdf", output: out });
    expect(r.exitCode).toBe(1);
    expect(r.output).toBe(`scanx: PDF report written to ${out}`);
    expect(isPdf(out)).toBe(true);
    const text = pdfText(out);
    expect(text).toContain("Result Summary");
    expect(text).toContain("Hardcoded AWS Access Key");
    // no trace: the flagged source line is read from the scanned tree
    expect(text).toContain('1.  const k = "AKIAQWERTYUIOPASDFGH";');
    // no history: no status distribution
    expect(text).not.toContain("Results Distribution By Status");
  });

  it("requires --output: a PDF is never written to the terminal", async () => {
    const root = repo();
    const r = await runScan({ rootDir: root, format: "pdf" });
    expect(r.exitCode).toBe(2);
    expect(r.output).toBe("scanx: scanner error: --format pdf needs --output <file>");
  });

  it("an unwritable --output is a scanner error, not a crash", async () => {
    const root = repo();
    const out = join(tmpdir(), `scanx-no-such-dir-${Date.now()}`, "report.pdf");
    const r = await runScan({ rootDir: root, format: "pdf", output: out });
    expect(r.exitCode).toBe(2);
    expect(r.output).toMatch(/^scanx: scanner error: cannot write PDF report/);
    expect(existsSync(out)).toBe(false);
  });
});

const TEST_DB_URL = process.env.SCANX_TEST_DB_URL;
const describeDb = TEST_DB_URL ? describe : describe.skip;

describeDb("PDF status from scan history", { timeout: 60000 }, () => {
  it("a recorded scan's PDF splits findings into new and recurrent against the previous scan", async () => {
    const schema = `scanx_pdfst_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const env = { SCANX_DB_URL: TEST_DB_URL };
    try {
      const root = repo(`history:\n  schema: ${schema}\n  project: acme/app\n`);
      const dir = mkdtempSync(join(tmpdir(), "scanx-pdf-out-"));
      await runScan({ rootDir: root, format: "pdf", output: join(dir, "1.pdf"), env });
      expect(pdfText(join(dir, "1.pdf"))).toContain("First recorded scan of the project");
      writeFileSync(join(root, "src", "b.ts"), 'const j = "AKIAZXCVBNMLKJHGFDSA";\n');
      await runScan({ rootDir: root, format: "pdf", output: join(dir, "2.pdf"), env });
      const text = pdfText(join(dir, "2.pdf"));
      expect(text).toContain("Results Distribution By Status");
      expect(text).toContain("Recurrent");
      expect(text).not.toContain("First recorded scan of the project");
    } finally {
      const c = new pg.Client({ connectionString: TEST_DB_URL });
      await c.connect();
      try { await c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await c.end(); }
    }
  });
});

describeDb("history export --format pdf", { timeout: 60000 }, () => {
  it("writes a recorded scan as a PDF, and needs --output", async () => {
    const schema = `scanx_pdf_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
    const env = { SCANX_DB_URL: TEST_DB_URL };
    try {
      const root = repo(`history:\n  schema: ${schema}\n  project: acme/app\n`);
      await runScan({ rootDir: root, format: "json", env });
      const out = join(mkdtempSync(join(tmpdir(), "scanx-pdf-out-")), "history.pdf");
      const r = await runHistory("export", { rootDir: root, format: "pdf", ref: "latest", output: out }, env);
      expect(r.exitCode).toBe(0);
      expect(r.output).toBe(`scanx: PDF report written to ${out}`);
      expect(isPdf(out)).toBe(true);
      const text = pdfText(out);
      expect(text).toContain("Scan ID");
      expect(text).toContain("First recorded scan of the project");
      // the working tree is at the scanned commit: source lines are shown
      expect(text).toContain('1.  const k = "AKIAQWERTYUIOPASDFGH";');
      const missing = await runHistory("export", { rootDir: root, format: "pdf", ref: "latest" }, env);
      expect(missing.exitCode).toBe(1);
      expect(missing.output).toBe("scanx history: --format pdf needs --output <file>");
    } finally {
      const c = new pg.Client({ connectionString: TEST_DB_URL });
      await c.connect();
      try { await c.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } finally { await c.end(); }
    }
  });
});
