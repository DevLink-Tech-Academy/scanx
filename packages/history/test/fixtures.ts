import type { Finding } from "@scanx-sec/core";
import type { ScanReport } from "@scanx-sec/reporters";
import type { RecordMeta, ScanIdentity } from "@scanx-sec/history";

const fp = (n: number) => n.toString(16).padStart(64, "0");

/** Three findings covering every stored shape: trace, metadata, group; plus metrics and a warning. */
export function sampleReport(): ScanReport {
  const findings: Finding[] = [
    {
      ruleId: "js.sql-injection", analyzer: "sast", severity: "critical", cwe: "CWE-89", owasp: "A03:2021",
      message: "User input reaches a SQL query", file: "src/db.js", startLine: 10, endLine: 10,
      trace: [
        { file: "src/app.js", line: 3, snippet: "const q = req.query.q", note: "source" },
        { file: "src/db.js", line: 10, snippet: "db.query(q)" },
      ],
      fix: "Use a parameterised query.", fingerprint: fp(1),
    },
    {
      ruleId: "secrets-aws-access-key", analyzer: "secrets", severity: "high",
      message: "AWS access key ID detected", file: "config.js", startLine: 2, endLine: 2,
      fingerprint: fp(2), metadata: { ai: { confidence: 0.4 } },
    },
    {
      ruleId: "js.route-missing-authz", analyzer: "sast", severity: "medium",
      message: "Route has no authorization guard", file: "src/routes.js", startLine: 5, endLine: 5,
      fingerprint: fp(3), group: { key: "g1", title: "No authorization on routes", by: "project" },
    },
  ];
  return {
    findings,
    summary: {
      filesScanned: 12, filesSkipped: 1, filesErrored: 0, durationMs: 345,
      warnings: ["skipped large file big.min.js"],
      analyzerStatus: { secrets: "ok", sast: "ok" },
      metrics: { linkMs: 12 },
    },
    stats: { suppressed: 1, baselined: 0, deduped: 2, disabledByConfig: 0 },
    failed: true, failOn: "high", degraded: false, exitCode: 1,
  };
}

export function bigReport(n: number): ScanReport {
  const r = sampleReport();
  r.findings = Array.from({ length: n }, (_, i) => ({
    ruleId: "js.xss", analyzer: "sast", severity: "medium", message: "m", file: `f${i % 50}.js`,
    startLine: i + 1, endLine: i + 1, fingerprint: fp(1000 + i),
  }) as Finding);
  return r;
}

export function sampleIdentity(): ScanIdentity {
  return {
    projectKey: "github.com/org/app", projectName: "github.com/org/app",
    repoId: "github.com/org/app", rootCommit: "a".repeat(40), remoteUrl: "github.com/org/app",
    branch: "main", commitSha: "b".repeat(40), commitTime: "2026-01-02T03:04:05Z",
    committerName: "Ada Committer", committerEmail: "ada@example.test",
    authorName: "Bob Author", authorEmail: "bob@example.test", dirty: false, mainBranch: "main",
  };
}

export function sampleMeta(): RecordMeta {
  return {
    startedAt: new Date("2026-01-02T04:00:00Z"), finishedAt: new Date("2026-01-02T04:00:01Z"),
    scanxVersion: "0.1.0", rulesHash: "c".repeat(64), analyzers: ["secrets", "sast"],
  };
}
