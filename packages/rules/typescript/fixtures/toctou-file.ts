import * as fs from "fs";
function save(p: string, data: string) {
  if (!fs.existsSync(p)) {
    fs.writeFileSync(p, data); // expect-finding: js.toctou-file covers: fs
  }
}
// Hardened: create exclusively (fails if it exists), no separate check.
function saveSafe(p: string, data: string, other: string) {
  if (fs.existsSync(other)) return;
  fs.writeFileSync(p, data, { flag: "wx" });
}
// Depth parity (phase 3): fs.promises access / stat, then use by path.
async function loadCached(p: string) {
  await fs.promises.access(p);
  return fs.promises.readFile(p, "utf8"); // expect-finding: js.toctou-file covers: fs.promises
}
async function writeIfAbsent(p: string, data: string) {
  const st = await fs.promises.stat(p).catch(() => null);
  if (!st) await fs.promises.writeFile(p, data); // expect-finding: js.toctou-file
}
// Hardened: a check on a different path; an exclusive-create write.
async function writeExclusive(p: string, data: string, lock: string) {
  await fs.promises.access(lock);
  await fs.promises.writeFile(p, data, { flag: "wx" });
}
