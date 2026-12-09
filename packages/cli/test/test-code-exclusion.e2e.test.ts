import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runScan } from "@scanx-sec/cli";

// The same vulnerable line in production code and in every common test /
// vendored / generated location. Users expect SAST findings only for code that
// ships; test code is full of deliberately unsafe inputs. Secrets are different
// — a real credential committed in a test file is still leaked — so the secrets
// analyzer keeps scanning test files (asserted below).
const EVAL = "function h(req) { eval(req.query.x); }\n";
const GO_CMD = 'package x\nimport ("net/http"; "os/exec")\nfunc H(w http.ResponseWriter, r *http.Request) { exec.Command(r.URL.Query().Get("c")) }\n';

function repo(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "scanx-testexcl-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), content, "utf8");
  }
  return root;
}

interface JsonFinding { ruleId: string; file: string }

describe("sast skips test, vendored and generated code by default", () => {
  it("reports the production file only, keeps secrets in tests, and honours sast.skipTests: false", async () => {
    const files: Record<string, string> = {
      "src/g.js": EVAL,
      "src/handler.go": GO_CMD,
      "test/a.js": EVAL,
      "tests/a2.js": EVAL,
      "__tests__/b.ts": EVAL,
      "src/c.test.js": EVAL,
      "src/d.spec.ts": EVAL,
      "src/handler_test.go": GO_CMD,
      "node_modules/c.js": EVAL,
      "vendor/d.js": EVAL,
      "dist/e.js": EVAL,
      "f.min.js": EVAL,
      // a real-looking key in a test file: secrets must still see it
      "test/creds.js": 'const k = "AKIAQWERTYUIOPASDFGH";\n',
    };
    const root = repo(files);
    try {
      const r = await runScan({ rootDir: root, analyzers: ["secrets", "sast"], format: "json" });
      const findings = (JSON.parse(r.output) as { findings: JsonFinding[] }).findings;
      const sast = findings.filter((f) => !f.ruleId.startsWith("secrets")).map((f) => f.file).sort();
      expect(sast).toEqual(["src/g.js", "src/handler.go"]);
      expect(findings.some((f) => f.ruleId.startsWith("secrets") && f.file === "test/creds.js")).toBe(true);

      // opt back in: every test-location file is analyzed again (the always-
      // excluded vendored/generated paths stay excluded)
      writeFileSync(join(root, "scanx.yaml"), "sast:\n  skipTests: false\n");
      const all = await runScan({ rootDir: root, analyzers: ["sast"], format: "json" });
      const allFiles = (JSON.parse(all.output) as { findings: JsonFinding[] }).findings.map((f) => f.file).sort();
      expect(allFiles).toEqual([
        "__tests__/b.ts", "src/c.test.js", "src/d.spec.ts", "src/g.js", "src/handler.go",
        "src/handler_test.go", "test/a.js", "tests/a2.js",
      ]);

      // sast.testDirs replaces the directory list (file-name conventions still apply)
      writeFileSync(join(root, "scanx.yaml"), "sast:\n  testDirs: [tests]\n");
      const custom = await runScan({ rootDir: root, analyzers: ["sast"], format: "json" });
      const customFiles = (JSON.parse(custom.output) as { findings: JsonFinding[] }).findings.map((f) => f.file).sort();
      expect(customFiles).toEqual(["__tests__/b.ts", "src/g.js", "src/handler.go", "test/a.js"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 60000);
});

describe("test code and fixtures (FP tuning S4)", () => {
  it("sast skips fixtures/ dirs; secrets reports test code (dirs, fixtures, executor test names) at low with testCode", async () => {
    const SECRET = 'class K { static final String API_KEY = "Zx9Kq2Lm8Np4Rt6Vb1Wc3Yd5"; }\n';
    const root = repo({
      "src/g.js": EVAL,
      "src/fixtures/h.js": EVAL,
      "src/main/java/a/Prod.java": SECRET,
      "src/main/java/a/LoginIT.java": SECRET,
      "src/main/java/a/fixtures/Synthetic.java": SECRET,
      "src/test/java/a/Unit.java": SECRET,
    });
    try {
      const r = await runScan({ rootDir: root, analyzers: ["secrets", "sast"], format: "json" });
      const findings = (JSON.parse(r.output) as { findings: (JsonFinding & { severity: string; metadata?: { testCode?: boolean } })[] }).findings;
      // SAST scope is unchanged (review I10): fixtures/ code is analysed; only the hard-coded
      // credential rule treats fixtures/ as synthetic data.
      expect(findings.filter((f) => f.ruleId === "js.eval-injection").map((f) => f.file).sort()).toEqual(["src/fixtures/h.js", "src/g.js"]);
      expect(findings.filter((f) => f.ruleId === "java.hardcoded-credential").map((f) => f.file)).toEqual(["src/main/java/a/Prod.java"]);
      const secrets = findings.filter((f) => f.ruleId === "secrets-high-entropy").map((f) => `${f.file}:${f.severity}:${f.metadata?.testCode === true}`).sort();
      expect(secrets).toEqual([
        "src/main/java/a/LoginIT.java:low:true", "src/main/java/a/Prod.java:high:false",
        "src/main/java/a/fixtures/Synthetic.java:low:true", "src/test/java/a/Unit.java:low:true",
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 60000);
});
