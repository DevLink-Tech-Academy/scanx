import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { loadAdvisoryDb, matchAdvisories, isAffected, type Dependency } from "@scanx-sec/sca";

const OSV = fileURLToPath(new URL("./fixtures/osv", import.meta.url));
const dep = (ecosystem: Dependency["ecosystem"], name: string, version: string, line = 1): Dependency =>
  ({ ecosystem, name, version, direct: true, line });

describe("offline advisory matching (Plan 11 Task 2)", () => {
  it("one affected and one unaffected dependency -> exactly one finding with the fixed version", async () => {
    const db = await loadAdvisoryDb(OSV, ["npm"], () => {});
    const fs = matchAdvisories("web/package-lock.json", [dep("npm", "lodash", "4.17.20", 10), dep("npm", "@babel/core", "7.1.0", 13)], db);
    expect(fs).toHaveLength(1);
    expect(fs[0]).toMatchObject({
      ruleId: "sca.npm", analyzer: "sca", severity: "high", cwe: "CWE-77",
      file: "web/package-lock.json", startLine: 10, endLine: 10,
      message: "lodash@4.17.20 is affected by GHSA-35jh-r3h4-6jhm (Command Injection in lodash); fixed in 4.17.21",
    });
    expect(fs[0]!.metadata).toMatchObject({ advisory: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"] });
  });
  it("the fixed version is the first fix above the installed version, across ranges", async () => {
    const db = await loadAdvisoryDb(OSV, ["npm", "PyPI"], () => {});
    const [m] = matchAdvisories("package-lock.json", [dep("npm", "minimist", "1.2.5")], db);
    expect(m!.message).toMatch(/fixed in 1\.2\.6$/);
    expect(m!.severity).toBe("critical");
    expect(matchAdvisories("package-lock.json", [dep("npm", "minimist", "0.2.4"), dep("npm", "minimist", "1.2.6")], db)).toEqual([]);
    const [d] = matchAdvisories("requirements.txt", [dep("PyPI", "Django", "3.1.5")], db);
    expect(d!.message).toMatch(/fixed in 3\.1\.12$/);
    expect(d!.severity).toBe("medium");
  });
  it("withdrawn advisories are ignored", async () => {
    const db = await loadAdvisoryDb(OSV, ["npm"], () => {});
    const ids = matchAdvisories("p", [dep("npm", "lodash", "4.17.20")], db).map((f) => f.metadata.advisory);
    expect(ids).toEqual(["GHSA-35jh-r3h4-6jhm"]);
  });
  it("last_affected and explicit version lists; PyPI names normalised; unscored defaults to medium", async () => {
    const db = await loadAdvisoryDb(OSV, ["PyPI"], () => {});
    const hits = matchAdvisories("poetry.lock", [dep("PyPI", "urllib3", "1.26.4"), dep("PyPI", "urllib3", "1.26.5"), dep("PyPI", "pyyaml", "5.3.1"), dep("PyPI", "pyyaml", "5.4")], db);
    expect(hits.map((f) => f.message)).toEqual([
      "urllib3@1.26.4 is affected by GHSA-urllib3-last (urllib3 issue with no fix yet); no fixed version",
      "pyyaml@5.3.1 is affected by PYSEC-2020-176 (PyYAML arbitrary code execution); no fixed version",
    ]);
    expect(hits[0]!.severity).toBe("medium");
  });
  it("range edge cases: introduced 0, multiple ranges, last_affected", () => {
    const aff = (events: Record<string, string>[]) => ({ package: { ecosystem: "npm", name: "x" }, ranges: [{ type: "SEMVER", events }] });
    expect(isAffected("npm", "0.0.1", aff([{ introduced: "0" }]))).toBe(true);
    expect(isAffected("npm", "1.0.0", aff([{ introduced: "0" }, { fixed: "1.0.0" }]))).toBe(false);
    expect(isAffected("npm", "1.5.0", aff([{ introduced: "1.0.0" }, { fixed: "1.2.0" }, { introduced: "2.0.0" }, { fixed: "2.1.0" }]))).toBe(false);
    expect(isAffected("npm", "2.0.5", aff([{ introduced: "1.0.0" }, { fixed: "1.2.0" }, { introduced: "2.0.0" }, { fixed: "2.1.0" }]))).toBe(true);
    expect(isAffected("npm", "1.3.0", aff([{ introduced: "1.0.0" }, { last_affected: "1.3.0" }]))).toBe(true);
    expect(isAffected("npm", "1.3.1", aff([{ introduced: "1.0.0" }, { last_affected: "1.3.0" }]))).toBe(false);
    expect(isAffected("npm", "0.9.0", aff([{ introduced: "1.0.0" }]))).toBe(false);
  });
  it("a missing ecosystem directory loads as empty, with a warning", async () => {
    const warnings: string[] = [];
    const db = await loadAdvisoryDb(OSV, ["Maven"], (m) => warnings.push(m));
    expect(matchAdvisories("pom.xml", [dep("Maven", "a:b", "1.0")], db)).toEqual([]);
    expect(warnings.join("\n")).toMatch(/Maven/);
  });
  it("findings carry a stable fingerprint per (file, package, version, advisory)", async () => {
    const db = await loadAdvisoryDb(OSV, ["npm"], () => {});
    const a = matchAdvisories("package-lock.json", [dep("npm", "lodash", "4.17.20", 10)], db)[0]!;
    const b = matchAdvisories("package-lock.json", [dep("npm", "lodash", "4.17.20", 99)], db)[0]!;
    expect(a.fingerprint).toBe(b.fingerprint);
  });
});
