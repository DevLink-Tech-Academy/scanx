import { describe, it, expect } from "vitest";
import { computeGroupKey, groupFindings, type Finding } from "@scanx-sec/core";

const f = (over: Partial<Finding>): Finding => ({
  ruleId: "cs.route-missing-authz", analyzer: "sast", severity: "medium", message: "m",
  file: "A.cs", startLine: 1, endLine: 1, fingerprint: "x", ...over,
});
const proj = { key: computeGroupKey("cs.route-missing-authz", ""), title: "No global guard", by: "project" as const };

describe("computeGroupKey", () => {
  it("is 16 hex chars, stable, and scope-sensitive", () => {
    const k = computeGroupKey("r", "");
    expect(k).toMatch(/^[0-9a-f]{16}$/);
    expect(computeGroupKey("r", "")).toBe(k);
    expect(computeGroupKey("r", "a/B.cs")).not.toBe(k);
    expect(computeGroupKey("r2", "")).not.toBe(k);
  });
  it("normalizes Windows separators", () => {
    expect(computeGroupKey("r", "a\\B.cs")).toBe(computeGroupKey("r", "a/B.cs"));
  });
});

describe("groupFindings", () => {
  it("groups by key, keeps ungrouped findings in order, and orders members by file then line", () => {
    const input = [
      f({ file: "B.cs", startLine: 9, fingerprint: "1", group: proj }),
      f({ ruleId: "cs.xss", fingerprint: "2" }),
      f({ file: "A.cs", startLine: 5, fingerprint: "3", group: proj }),
      f({ ruleId: "cs.sql-injection", fingerprint: "4" }),
    ];
    const { groups, ungrouped } = groupFindings(input);
    expect(ungrouped.map((x) => x.fingerprint)).toEqual(["2", "4"]);
    expect(groups).toHaveLength(1);
    expect(groups[0]).toMatchObject({ key: proj.key, ruleId: "cs.route-missing-authz", title: "No global guard", by: "project" });
    expect(groups[0]!.findings.map((x) => x.fingerprint)).toEqual(["3", "1"]);
    expect(groups[0]!.file).toBeUndefined();
  });
  it("takes the highest member severity (a config override can raise one member)", () => {
    const { groups } = groupFindings([f({ fingerprint: "1", group: proj }), f({ fingerprint: "2", severity: "high", group: proj })]);
    expect(groups[0]!.severity).toBe("high");
  });
  it("keeps a one-member group, sets file for by: file, and orders groups by severity, rule, file", () => {
    const fileKey = (file: string) => ({ key: computeGroupKey("cs.idor-candidate", file), title: "IDOR", by: "file" as const });
    const { groups } = groupFindings([
      f({ ruleId: "cs.idor-candidate", file: "Z.cs", fingerprint: "1", group: fileKey("Z.cs") }),
      f({ ruleId: "cs.idor-candidate", file: "A.cs", fingerprint: "2", group: fileKey("A.cs") }),
      f({ fingerprint: "3", severity: "high", group: proj }),
    ]);
    expect(groups.map((g) => [g.ruleId, g.file ?? ""])).toEqual([
      ["cs.route-missing-authz", ""], ["cs.idor-candidate", "A.cs"], ["cs.idor-candidate", "Z.cs"],
    ]);
    expect(groups[1]!.findings).toHaveLength(1);
  });
  it("orders members and groups by code point, independent of the host locale", () => {
    const { groups } = groupFindings([f({ file: "b.cs", fingerprint: "1", group: proj }), f({ file: "B.cs", fingerprint: "2", group: proj }), f({ file: "a.cs", fingerprint: "3", group: proj })]);
    expect(groups[0]!.findings.map((x) => x.file)).toEqual(["B.cs", "a.cs", "b.cs"]);
  });
  it("handles an empty list", () => {
    expect(groupFindings([])).toEqual({ groups: [], ungrouped: [] });
  });
});
