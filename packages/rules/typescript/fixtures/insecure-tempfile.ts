import * as fs from "fs";
function scratch(data: string) {
  fs.writeFileSync("/tmp/report.csv", data); // expect-finding: js.insecure-tempfile covers: fs
}
// Hardened: a private temp directory with a random name.
function scratchSafe(data: string, os: any, path: any) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rep-"));
  fs.writeFileSync(path.join(dir, "report.csv"), data);
}
// Depth parity (phase 3): a fixed name in the shared os.tmpdir().
function tmpFixed(data: string, os: any, path: any) {
  fs.writeFileSync(path.join(os.tmpdir(), "export.json"), data); // expect-finding: js.insecure-tempfile covers: os.tmpdir
}
function tmpFixedStream(os: any, path: any) {
  return fs.createWriteStream(path.join(os.tmpdir(), "upload.bin")); // expect-finding: js.insecure-tempfile
}
// Hardened: a random name in the shared tmpdir; a fixed name in a private dir.
function tmpRandom(data: string, os: any, path: any, crypto: any) {
  fs.writeFileSync(path.join(os.tmpdir(), `export-${crypto.randomUUID()}.json`), data);
  fs.writeFileSync(path.join(os.tmpdir(), crypto.randomUUID()), data);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exp-"));
  fs.writeFileSync(path.join(dir, "export.json"), data);
}
