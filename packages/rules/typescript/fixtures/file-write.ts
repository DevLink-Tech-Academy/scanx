import * as fs from "fs";
function writeIt(req: any) {
  fs.writeFileSync("/srv/out/" + req.query.name, "data"); // expect-finding: js.file-write covers: fs
}
function appendIt(req: any) {
  fs.appendFile(req.body.log, "line", () => {}); // expect-finding: js.file-write
}
function streamOut(req: any) {
  fs.createWriteStream(req.query.dest); // expect-finding: js.file-write
}
function renameIt(req: any) {
  fs.renameSync("/tmp/a", req.query.to); // expect-finding: js.file-write
}
async function writePromise(req: any) {
  await fs.promises.writeFile(req.query.dest, "data"); // expect-finding: js.file-write covers: fs.promises
}
// Hardened: fixed destination, tainted CONTENT only.
function contentOnly(req: any) {
  fs.writeFileSync("/srv/out/report.txt", req.body.text);
}
// Depth parity (phase 3): fs-extra's write / move APIs.
declare const fse: any;
async function extraOut(req: any) {
  await fse.outputFile("/srv/out/" + req.query.name, "data"); // expect-finding: js.file-write covers: fs-extra
}
async function extraJson(req: any) {
  await fse.outputJson(req.body.dest, { ok: true }); // expect-finding: js.file-write
}
function extraWriteJson(req: any) {
  fse.writeJsonSync(req.query.dest, { ok: true }); // expect-finding: js.file-write
}
async function extraMove(req: any) {
  await fse.move("/srv/tmp/upload", req.body.to); // expect-finding: js.file-write
}
// Hardened: fixed destination, tainted content / source only.
async function extraSafe(req: any) {
  await fse.outputJson("/srv/out/report.json", req.body);
  await fse.move(req.body.from, "/srv/archive/fixed");
}
// Hardened: an ordinary move(...) that is not fs-extra.
function chessMove(req: any, board: any) {
  board.move(req.body.from, req.body.to);
}
