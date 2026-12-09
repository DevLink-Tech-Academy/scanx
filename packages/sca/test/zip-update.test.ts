import { describe, it, expect } from "vitest";
import { mkdtempSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync, crc32 } from "node:zlib";
import { readZip, updateAdvisoryDb, loadAdvisoryDb, matchAdvisories } from "@scanx-sec/sca";

/** A minimal zip writer for tests: stored and deflated entries, central directory, EOCD. */
function makeZip(entries: { name: string; data: string; deflate?: boolean }[]): Buffer {
  const locals: Buffer[] = [], centrals: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const raw = Buffer.from(e.data, "utf8");
    const body = e.deflate ? deflateRawSync(raw) : raw;
    const name = Buffer.from(e.name, "utf8");
    const crc = crc32(raw);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(e.deflate ? 8 : 0, 8);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(body.length, 18); local.writeUInt32LE(raw.length, 22); local.writeUInt16LE(name.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(e.deflate ? 8 : 0, 10);
    central.writeUInt32LE(crc, 16); central.writeUInt32LE(body.length, 20); central.writeUInt32LE(raw.length, 24); central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, name, body);
    centrals.push(central, name);
    offset += local.length + name.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

const ADV = (id: string, name: string, fixed: string) => JSON.stringify({
  id, summary: `issue in ${name}`,
  affected: [{ package: { ecosystem: "npm", name }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }],
});

describe("zip reader (Plan 11 Task 2)", () => {
  it("reads stored and deflated entries through the central directory", () => {
    const zip = makeZip([{ name: "a.json", data: "{\"a\":1}" }, { name: "dir/b.json", data: "x".repeat(5000), deflate: true }]);
    const entries = readZip(zip);
    expect(entries.map((e) => e.name)).toEqual(["a.json", "dir/b.json"]);
    expect(entries[0]!.data().toString("utf8")).toBe("{\"a\":1}");
    expect(entries[1]!.data().toString("utf8")).toBe("x".repeat(5000));
  });
  it("rejects a buffer that is not a zip", () => {
    expect(() => readZip(Buffer.from("not a zip at all"))).toThrow(/zip/i);
  });
});

describe("sca update (Plan 11 Task 2)", () => {
  it("downloads each ecosystem's OSV zip through the injected fetch and writes a loadable index", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-osv-"));
    const urls: string[] = [];
    const zip = makeZip([{ name: "GHSA-1.json", data: ADV("GHSA-1", "lodash", "4.17.21"), deflate: true }, { name: "GHSA-2.json", data: ADV("GHSA-2", "qs", "6.10.3") }]);
    const fetchImpl = async (url: string) => {
      urls.push(url);
      return { ok: true, status: 200, arrayBuffer: async () => zip.buffer.slice(zip.byteOffset, zip.byteOffset + zip.byteLength) };
    };
    const summary = await updateAdvisoryDb({ dbPath: dir, feedUrl: "https://feed.example/osv", ecosystems: ["npm"], fetchImpl });
    expect(urls).toEqual(["https://feed.example/osv/npm/all.zip"]);
    expect(summary).toEqual([{ ecosystem: "npm", advisories: 2 }]);
    expect(existsSync(join(dir, "npm", "index.json"))).toBe(true);
    expect(JSON.parse(readFileSync(join(dir, "npm", "index.json"), "utf8")).advisories).toHaveLength(2);
    const db = await loadAdvisoryDb(dir, ["npm"], () => {});
    expect(matchAdvisories("package-lock.json", [{ ecosystem: "npm", name: "qs", version: "6.10.0", direct: true, line: 3 }], db)).toHaveLength(1);
  });
  it("an HTTP failure for one ecosystem is reported and does not corrupt the others", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scanx-osv-"));
    const zip = makeZip([{ name: "GHSA-1.json", data: ADV("GHSA-1", "lodash", "4.17.21") }]);
    const fetchImpl = async (url: string) => url.includes("/PyPI/")
      ? { ok: false, status: 503, arrayBuffer: async () => new ArrayBuffer(0) }
      : { ok: true, status: 200, arrayBuffer: async () => zip.buffer.slice(zip.byteOffset, zip.byteOffset + zip.byteLength) };
    await expect(updateAdvisoryDb({ dbPath: dir, feedUrl: "https://feed.example/osv", ecosystems: ["npm", "PyPI"], fetchImpl }))
      .rejects.toThrow(/PyPI.*503/);
    expect(existsSync(join(dir, "npm", "index.json"))).toBe(true);
    expect(existsSync(join(dir, "PyPI", "index.json"))).toBe(false);
  });
});
