import { describe, it, expect } from "vitest";
import { compareVersions, cvss3BaseScore } from "@scanx-sec/sca";

const ascending = (eco: Parameters<typeof compareVersions>[0], vs: string[]) => {
  for (let i = 0; i + 1 < vs.length; i++) expect(compareVersions(eco, vs[i]!, vs[i + 1]!), `${vs[i]} < ${vs[i + 1]}`).toBeLessThan(0);
  for (let i = 0; i + 1 < vs.length; i++) expect(compareVersions(eco, vs[i + 1]!, vs[i]!), `${vs[i + 1]} > ${vs[i]}`).toBeGreaterThan(0);
};

describe("version ordering per ecosystem (Plan 11 Task 2)", () => {
  it("npm semver, prereleases before the release", () => {
    ascending("npm", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.2.3", "1.2.10", "2.0.0"]);
    expect(compareVersions("npm", "1.2.3+build.5", "1.2.3")).toBe(0);
  });
  it("Go: v prefix, pseudo-versions and +incompatible", () => {
    ascending("Go", ["0.0.0-20210405180319-a5a99cb37ef4", "0.0.1", "1.7.0", "1.10.0"]);
    expect(compareVersions("Go", "v3.2.0+incompatible", "3.2.0")).toBe(0);
  });
  it("PyPI PEP 440 subset: epochs, dev / pre / post releases, zero padding", () => {
    ascending("PyPI", ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1", "2.0", "1!0.1"]);
    expect(compareVersions("PyPI", "1.0", "1.0.0")).toBe(0);
    expect(compareVersions("PyPI", "1.0.0-rc.1", "1.0rc1")).toBe(0);
  });
  it("Maven: qualifiers and extra numeric segments", () => {
    ascending("Maven", ["1.0-alpha-1", "1.0-beta", "1.0-milestone-1", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0-sp1", "1.0.1", "2.9.10", "2.9.10.1"]);
    expect(compareVersions("Maven", "1.0.RELEASE", "1.0")).toBe(0);
    expect(compareVersions("Maven", "1.0-final", "1.0")).toBe(0);
    ascending("Maven", ["30.0-jre", "30.1-jre"]);
  });
  it("NuGet and Packagist: dotted numeric with prereleases", () => {
    ascending("NuGet", ["1.0.0-preview.1", "1.0.0", "12.0.1", "12.0.10", "12.0.10.1"]);
    ascending("Packagist", ["7.0.0-beta1", "7.0.0-RC1", "7.0.0", "v7.2.0", "7.10.0"]);
  });
});

describe("CVSS v3 base score (Plan 11 Task 2)", () => {
  it("computes the published base scores", () => {
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")).toBe(7.2);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")).toBe(6.1);
    expect(cvss3BaseScore("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N")).toBe(3.1);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).toBe(0);
  });
  it("returns null for a vector it cannot score (v2 / v4 / malformed)", () => {
    expect(cvss3BaseScore("AV:N/AC:L/Au:N/C:P/I:P/A:P")).toBeNull();
    expect(cvss3BaseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")).toBeNull();
    expect(cvss3BaseScore("garbage")).toBeNull();
  });
});
