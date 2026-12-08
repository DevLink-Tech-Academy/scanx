import { inflateRawSync } from "node:zlib";

export interface ZipEntry { name: string; data(): Buffer }

const U16 = 0xffff, U32 = 0xffffffff;

/**
 * A minimal zip reader (no dependency): finds the end-of-central-directory
 * record — the zip64 one when the classic record's count / size / offset are
 * sentinels (archives over 65,535 entries, such as OSV's npm export) — walks
 * the central directory, and inflates stored (0) or deflated (8) entries on
 * demand, reading per-entry zip64 extra fields for sentinel sizes / offsets.
 * A sentinel without zip64 records is an error, never a silent truncation.
 * Encryption and multi-disk archives are not supported.
 */
export function readZip(buf: Buffer): ZipEntry[] {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not a zip archive (no end-of-central-directory record)");
  let count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  if (count === U16 || p === U32 || buf.readUInt32LE(eocd + 12) === U32) {
    const loc = eocd - 20;
    if (loc < 0 || buf.readUInt32LE(loc) !== 0x07064b50) throw new Error("zip64 archive without a zip64 end-of-central-directory locator");
    const e64 = Number(buf.readBigUInt64LE(loc + 8));
    if (buf.readUInt32LE(e64) !== 0x06064b50) throw new Error("corrupt zip64 end-of-central-directory record");
    count = Number(buf.readBigUInt64LE(e64 + 32));
    p = Number(buf.readBigUInt64LE(e64 + 48));
  }
  const entries: ZipEntry[] = [];
  for (let k = 0; k < count; k++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error("corrupt zip central directory");
    const method = buf.readUInt16LE(p + 10);
    let size = buf.readUInt32LE(p + 20);
    const rawSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28), extraLen = buf.readUInt16LE(p + 30), commentLen = buf.readUInt16LE(p + 32);
    let local = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    if (size === U32 || rawSize === U32 || local === U32) {
      // zip64 extended information: the sentinel fields, in this order.
      let x = p + 46 + nameLen;
      const end = x + extraLen;
      while (x + 4 <= end) {
        const id = buf.readUInt16LE(x), len = buf.readUInt16LE(x + 2);
        if (id === 0x0001) {
          let f = x + 4;
          if (rawSize === U32) f += 8;
          if (size === U32) { size = Number(buf.readBigUInt64LE(f)); f += 8; }
          if (local === U32) local = Number(buf.readBigUInt64LE(f));
          break;
        }
        x += 4 + len;
      }
    }
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith("/")) continue;
    const at = local, bodySize = size;
    entries.push({
      name,
      data: () => {
        if (buf.readUInt32LE(at) !== 0x04034b50) throw new Error(`corrupt zip entry ${name}`);
        const start = at + 30 + buf.readUInt16LE(at + 26) + buf.readUInt16LE(at + 28);
        const body = buf.subarray(start, start + bodySize);
        if (method === 0) return Buffer.from(body);
        if (method === 8) return inflateRawSync(body);
        throw new Error(`unsupported zip compression method ${method} for ${name}`);
      },
    });
  }
  return entries;
}
