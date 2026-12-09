import { describe, it, expect } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { crc32 } from "node:zlib";
import { loadConfig } from "@scanx-sec/core";
import { readZip, parseLockfile, matchAdvisories, ScaAnalyzer, type AdvisoryDb, type OsvAdvisory } from "@scanx-sec/sca";

/** A stored-entry zip whose end records use the zip64 form (count / offset sentinels). */
function zip64(entries: string[]): Buffer {
  const parts: Buffer[] = [], central: Buffer[] = [];
  let offset = 0;
  for (const n of entries) {
    const name = Buffer.from(n), data = Buffer.from(`{"n":"${n}"}`);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt32LE(crc32(data), 14);
    local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(name.length, 26);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt32LE(crc32(data), 16);
    cd.writeUInt32LE(data.length, 20); cd.writeUInt32LE(data.length, 24); cd.writeUInt16LE(name.length, 28);
    cd.writeUInt32LE(offset, 42);
    parts.push(local, name, data); central.push(cd, name);
    offset += 30 + name.length + data.length;
  }
  const cdBuf = Buffer.concat(central);
  const eocd64 = Buffer.alloc(56);
  eocd64.writeUInt32LE(0x06064b50, 0); eocd64.writeBigUInt64LE(44n, 4);
  eocd64.writeBigUInt64LE(BigInt(entries.length), 24); eocd64.writeBigUInt64LE(BigInt(entries.length), 32);
  eocd64.writeBigUInt64LE(BigInt(cdBuf.length), 40); eocd64.writeBigUInt64LE(BigInt(offset), 48);
  const locator = Buffer.alloc(20);
  locator.writeUInt32LE(0x07064b50, 0); locator.writeBigUInt64LE(BigInt(offset + cdBuf.length), 8); locator.writeUInt32LE(1, 16);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(0xffff, 8); eocd.writeUInt16LE(0xffff, 10);
  eocd.writeUInt32LE(0xffffffff, 12); eocd.writeUInt32LE(0xffffffff, 16);
  return Buffer.concat([...parts, cdBuf, eocd64, locator, eocd]);
}

describe("final review fixes (Plan 11)", () => {
  it("C1: a zip64 archive is read through its zip64 end records", () => {
    const names = ["a.json", "b.json", "c.json"];
    const entries = readZip(zip64(names));
    expect(entries.map((e) => e.name)).toEqual(names);
    expect(entries[2]!.data().toString()).toBe('{"n":"c.json"}');
  });
  it("C1: sentinel counts without zip64 records are an error, never a silent truncation", () => {
    const z = zip64(["a.json"]);
    const noLocator = Buffer.concat([z.subarray(0, z.length - 22 - 20 - 56), z.subarray(z.length - 22)]);
    expect(() => readZip(noLocator)).toThrow(/zip64/i);
  });

  it("I1: a 6000-package package-lock parses in well under a second", () => {
    const packages: Record<string, unknown> = { "": { dependencies: {} } };
    for (let i = 0; i < 6000; i++) packages[`node_modules/pkg-${i}`] = { version: `1.0.${i}`, resolved: `https://r/pkg-${i}.tgz`, integrity: "sha512-" + "x".repeat(80) };
    const text = JSON.stringify({ lockfileVersion: 3, packages }, null, 2);
    const start = Date.now();
    const deps = parseLockfile("package-lock.json", text);
    expect(deps).toHaveLength(6000);
    expect(deps[5999]!.line).toBe(text.split("\n").findIndex((l) => l.includes('"node_modules/pkg-5999"')) + 1);
    expect(Date.now() - start).toBeLessThan(1500);
  });

  it("I2: pnpm v5 peer suffixes keep the package name", () => {
    const text = "lockfileVersion: 5.4\n\npackages:\n\n  /react-dom/18.2.0_react@18.2.0:\n    resolution: {integrity: x}\n\n  /@babel/core/7.20.0_biqbaboplfbrettd7655fr4n2y:\n    resolution: {integrity: y}\n";
    expect(parseLockfile("pnpm-lock.yaml", text).map((d) => [d.name, d.version])).toEqual([["react-dom", "18.2.0"], ["@babel/core", "7.20.0"]]);
  });

  const adv = (id: string, aliases: string[], extra: Partial<OsvAdvisory> = {}): OsvAdvisory => ({
    id, aliases, summary: `${id} summary`,
    affected: [{ package: { ecosystem: "PyPI", name: "django" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.2.5" }] }] }],
    ...extra,
  });
  const db = (advs: OsvAdvisory[]): AdvisoryDb => new Map([["PyPI", new Map([["django", advs]])]]) as AdvisoryDb;
  it("I3: aliased records of one vulnerability give one finding, at the highest severity, primary GHSA id", () => {
    const fs = matchAdvisories("requirements.txt", [{ ecosystem: "PyPI", name: "Django", version: "3.2.0", direct: true, line: 1 }], db([
      adv("PYSEC-2021-1", ["CVE-2021-1", "GHSA-aaaa-bbbb-cccc"]),
      adv("GHSA-aaaa-bbbb-cccc", ["CVE-2021-1", "PYSEC-2021-1"], { severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] }),
      adv("PYSEC-2021-9", ["CVE-2021-9"]),
    ]));
    expect(fs.map((f) => [f.metadata!.advisory, f.severity])).toEqual([["GHSA-aaaa-bbbb-cccc", "critical"], ["PYSEC-2021-9", "medium"]]);
    expect(fs[0]!.metadata!.aliases).toEqual(expect.arrayContaining(["PYSEC-2021-1", "CVE-2021-1"]));
  });
  it("I4: malicious-package records are critical", () => {
    const fs = matchAdvisories("requirements.txt", [{ ecosystem: "PyPI", name: "django", version: "1.0", direct: true, line: 1 }], db([adv("MAL-2024-1234", [])]));
    expect(fs[0]!.severity).toBe("critical");
  });

  it("I5: go.mod replace directives: same-module versions substitute, forks are checked as the fork, local paths are skipped", () => {
    const warnings: string[] = [];
    const text = [
      "module m", "", "require (",
      "\tgithub.com/x/y v1.9.0",
      "\tgithub.com/a/b v1.0.0",
      "\tgolang.org/x/net v0.1.0",
      ")", "",
      "replace github.com/x/y => github.com/x/y v1.9.1",
      "replace (",
      "\tgithub.com/a/b v1.0.0 => github.com/fork/b v1.0.3",
      "\tgolang.org/x/net => ../net",
      ")", "",
    ].join("\n");
    expect(parseLockfile("go.mod", text, { warn: (m) => warnings.push(m) }).map((d) => [d.name, d.version])).toEqual([
      ["github.com/x/y", "1.9.1"], ["github.com/fork/b", "1.0.3"],
    ]);
    expect(warnings.join("\n")).toMatch(/golang\.org\/x\/net/);
  });

  function repo(files: Record<string, string>) {
    const root = mkdtempSync(join(tmpdir(), "scanx-sca-fix-"));
    for (const [rel, text] of Object.entries(files)) { mkdirSync(join(root, rel, ".."), { recursive: true }); writeFileSync(join(root, rel), text); }
    return root;
  }
  const osvDir = (advs: Record<string, OsvAdvisory>) => {
    const d = mkdtempSync(join(tmpdir(), "scanx-osv-fix-"));
    mkdirSync(join(d, "PyPI"));
    for (const [n, a] of Object.entries(advs)) writeFileSync(join(d, "PyPI", `${n}.json`), JSON.stringify(a));
    return d;
  };
  async function run(root: string, files: string[], dbPath: string) {
    const config = loadConfig(root);
    config.sca = { ...config.sca, dbPath };
    const warnings: string[] = [];
    const findings = await new ScaAnalyzer().run({ rootDir: root, files }, { config, warn: (m) => warnings.push(m), reportSkip: () => {} });
    return { findings, warnings };
  }
  it("I6: requirements -r / -c includes are followed (cycle-safe); findings sit in the included file", async () => {
    const root = repo({
      "requirements.txt": "-r requirements/base.txt\nflask==2.0.1\n",
      "requirements/base.txt": "-c ../requirements.txt\nDjango==3.2.0\n",
    });
    const d = osvDir({ a: adv("GHSA-x", []) });
    const { findings } = await run(root, ["requirements.txt", "requirements/base.txt"], d);
    expect(findings.map((f) => [f.file, f.startLine])).toEqual([["requirements/base.txt", 2]]);
  });
  it("I7: no advisory data for any ecosystem the lockfiles need -> the analyzer fails (degraded), not a silent ok", async () => {
    const root = repo({ "requirements.txt": "Django==3.2.0\n" });
    await expect(run(root, ["requirements.txt"], join(root, "no-db"))).rejects.toThrow(/scanx sca update/);
  });
});
