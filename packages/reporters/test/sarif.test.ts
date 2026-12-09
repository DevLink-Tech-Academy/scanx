import { describe, it, expect } from "vitest";
import { SarifReporter, type ScanReport } from "@scanx-sec/reporters";
import type { Finding } from "@scanx-sec/core";

const base: ScanReport = {
  findings: [],
  summary: {
    filesScanned: 10, filesSkipped: 2, filesErrored: 1, durationMs: 42,
    warnings: [], analyzerStatus: { sast: "ok" },
  },
  stats: { suppressed: 1, baselined: 2, deduped: 0, disabledByConfig: 0 },
  failed: true,
  failOn: "high",
  degraded: false,
  exitCode: 1,
};

const patternFinding: Finding = {
  ruleId: "js.eval-injection", analyzer: "sast", severity: "high",
  cwe: "CWE-95", owasp: "A03:2021", message: "eval() with untrusted input",
  file: "src/app.js", startLine: 12, endLine: 12, fingerprint: "a".repeat(64),
};

const infoFinding: Finding = {
  ruleId: "secrets-aws-access-key", analyzer: "secrets", severity: "info",
  cwe: "CWE-798", message: "AWS access key ID detected in source (looks like a placeholder/example value)",
  file: "src/config.ts", startLine: 3, endLine: 3, fingerprint: "b".repeat(64),
};

const interproceduralFinding: Finding = {
  ruleId: "js.nosql-where-injection", analyzer: "sast", severity: "critical",
  cwe: "CWE-943", owasp: "A03:2021", message: "unsanitized input reaches a NoSQL query operator",
  file: "data/dao.js", startLine: 9, endLine: 9, fingerprint: "c".repeat(64),
  metadata: { interprocedural: true },
  trace: [
    { file: "routes/app.js", line: 4, snippet: "req.query.id", note: "source" },
    { file: "data/dao.js", line: 7, snippet: "id", note: "param id" },
    { file: "data/dao.js", line: 9, snippet: "{ $where: q }", note: "sink" },
  ],
};

function sarifOf(findings: Finding[]) {
  return JSON.parse(new SarifReporter({ toolVersion: "0.1.0" }).format({ ...base, findings }));
}

describe("SarifReporter", () => {
  it("emits a valid SARIF 2.1.0 envelope: $schema, version, tool.driver identity", () => {
    const sarif = sarifOf([patternFinding]);
    expect(sarif.$schema).toBe("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0].tool.driver.name).toBe("scanx");
    expect(sarif.runs[0].tool.driver.version).toBe("0.1.0");
  });

  it("emits one reportingDescriptor per fired rule, with id/shortDescription/tags from cwe+owasp", () => {
    const sarif = sarifOf([patternFinding]);
    const rules = sarif.runs[0].tool.driver.rules;
    expect(rules).toHaveLength(1);
    expect(rules[0].id).toBe("js.eval-injection");
    expect(rules[0].shortDescription.text).toBe("eval() with untrusted input");
    expect(rules[0].properties.tags).toEqual(["CWE-95", "A03:2021"]);
  });

  it("omits properties.tags when a finding has neither cwe nor owasp", () => {
    const untagged: Finding = { ...patternFinding, cwe: undefined, owasp: undefined };
    const sarif = sarifOf([untagged]);
    expect(sarif.runs[0].tool.driver.rules[0].properties).toBeUndefined();
  });

  it("dedupes reportingDescriptors across multiple findings of the same rule", () => {
    const sarif = sarifOf([patternFinding, { ...patternFinding, startLine: 20, endLine: 20 }]);
    expect(sarif.runs[0].tool.driver.rules).toHaveLength(1);
    expect(sarif.runs[0].results).toHaveLength(2);
  });

  it("maps severity to SARIF level: critical/high -> error, medium -> warning, low/info -> note", () => {
    const levels = (findings: Finding[]) => sarifOf(findings).runs[0].results.map((r: { level: string }) => r.level);
    expect(levels([{ ...patternFinding, severity: "critical" }])).toEqual(["error"]);
    expect(levels([{ ...patternFinding, severity: "high" }])).toEqual(["error"]);
    expect(levels([{ ...patternFinding, severity: "medium" }])).toEqual(["warning"]);
    expect(levels([{ ...patternFinding, severity: "low" }])).toEqual(["note"]);
    expect(levels([infoFinding])).toEqual(["note"]);
  });

  it("maps one result per finding: ruleId, message, forward-slash location, fingerprint", () => {
    const sarif = sarifOf([patternFinding]);
    const result = sarif.runs[0].results[0];
    expect(result.ruleId).toBe("js.eval-injection");
    expect(result.message.text).toBe("eval() with untrusted input");
    expect(result.locations[0].physicalLocation.artifactLocation.uri).toBe("src/app.js");
    expect(result.locations[0].physicalLocation.region.startLine).toBe(12);
    expect(result.locations[0].physicalLocation.region.endLine).toBe(12);
    expect(result.partialFingerprints.scanxFingerprint).toBe("a".repeat(64));
    expect(result.codeFlows).toBeUndefined();
  });

  it("an info-severity finding still produces a note-level result with no codeFlows", () => {
    const sarif = sarifOf([infoFinding]);
    const result = sarif.runs[0].results[0];
    expect(result.level).toBe("note");
    expect(result.ruleId).toBe("secrets-aws-access-key");
    expect(result.codeFlows).toBeUndefined();
  });

  it("encodes an interprocedural finding's trace as codeFlows[0].threadFlows[0].locations, one per step", () => {
    const sarif = sarifOf([interproceduralFinding]);
    const result = sarif.runs[0].results[0];
    const locations = result.codeFlows[0].threadFlows[0].locations;
    expect(locations).toHaveLength(3);
    expect(locations[0].location.physicalLocation.artifactLocation.uri).toBe("routes/app.js");
    expect(locations[0].location.physicalLocation.region.startLine).toBe(4);
    expect(locations[0].location.message.text).toBe("source");
    expect(locations[2].location.message.text).toBe("sink");
  });

  it("omits a threadFlowLocation's message when its trace step carries no note", () => {
    const noNote: Finding = {
      ...interproceduralFinding,
      trace: [{ file: "a.js", line: 1, snippet: "x" }],
    };
    const sarif = sarifOf([noNote]);
    const location = sarif.runs[0].results[0].codeFlows[0].threadFlows[0].locations[0];
    expect(location.location.message).toBeUndefined();
  });

  it("carries a fan-out finding's dispatch width as result.properties.dispatchCandidates, and only then", () => {
    const fanned: Finding = { ...interproceduralFinding, metadata: { interprocedural: true, dispatch: { candidates: 3 } } };
    const [withTag, exact] = sarifOf([fanned, interproceduralFinding]).runs[0].results;
    expect(withTag.properties).toEqual({ dispatchCandidates: 3 });
    expect(exact.properties).toBeUndefined();
  });

  it("emits zero results and zero rules for a clean scan", () => {
    const sarif = sarifOf([]);
    expect(sarif.runs[0].results).toEqual([]);
    expect(sarif.runs[0].tool.driver.rules).toEqual([]);
  });
});

import { computeGroupKey } from "@scanx-sec/core";

describe("SARIF root-cause groups", () => {
  it("marks a grouped result (properties only) and keeps a dispatch property alongside it", () => {
    const g = { key: computeGroupKey("js.eval-injection", ""), title: "T", by: "project" as const };
    const f: Finding = { ...patternFinding, group: g, metadata: { dispatch: { candidates: 3 } } };
    const sarif = JSON.parse(new SarifReporter({ toolVersion: "0.1.0" }).format({ ...base, findings: [f] }));
    const r = sarif.runs[0].results[0];
    expect(r.partialFingerprints["scanxGroup/v1"]).toBeUndefined();
    expect(r.partialFingerprints.scanxFingerprint).toBe(f.fingerprint);
    expect(r.properties.group).toEqual(g);
    expect(r.properties.dispatchCandidates).toBe(3);
  });
});
