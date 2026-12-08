import * as fs from "fs";
import * as path from "path";
function readUpload(req: any) {
  fs.readFileSync(path.join("/srv/uploads", req.query.file)); // expect-finding: js.path-traversal covers: fs
}
function streamIt(req: any) {
  fs.createReadStream("/srv/data/" + req.params.name); // expect-finding: js.path-traversal
}
function sendIt(req: any, res: any) {
  res.sendFile(req.query.p); // expect-finding: js.path-traversal covers: express
}
function downloadIt(req: any, res: any) {
  res.download(req.query.p); // expect-finding: js.path-traversal
}
function removeIt(req: any) {
  fs.unlinkSync(req.body.target); // expect-finding: js.path-traversal
}
function readAsync(req: any) {
  fs.readFile(req.query.f, "utf8", () => {}); // expect-finding: js.path-traversal
}
async function readPromise(req: any) {
  return fs.promises.readFile(req.query.f, "utf8"); // expect-finding: js.path-traversal covers: fs.promises
}
// Hardened: basename strips every directory component.
function safeRead(req: any) {
  fs.readFileSync(path.join("/srv/uploads", path.basename(req.query.file)));
}
// Hardened: a join that never reaches the filesystem is not a sink.
function urlJoin(req: any) {
  return path.join("/api", req.query.section);
}
// Depth parity (phase 3): bare calls imported from fs/promises / node:fs.
import { readFile, createReadStream, unlink } from "fs/promises";
async function namedRead(req: any) {
  return readFile(path.join("/srv/docs", req.query.doc), "utf8"); // expect-finding: js.path-traversal covers: fs/promises named imports
}
function namedStream(req: any) {
  return createReadStream("/srv/data/" + req.params.name); // expect-finding: js.path-traversal
}
async function namedUnlink(req: any) {
  await unlink(req.body.target); // expect-finding: js.path-traversal
}
// Hardened: basename / a constant path.
async function namedReadSafe(req: any) {
  await unlink(path.join("/srv/tmp", path.basename(req.body.target)));
  return readFile("/srv/docs/index.md", "utf8");
}
// Hardened: an ordinary receiver's readFile is not the bare fs call.
async function blobRead(req: any, bucket: any) {
  return bucket.readFile(req.query.key);
}
// Depth parity (phase 3): koa-send serves the path relative to its root, which
// "../" escapes when the root option is missing.
declare const send: any;
async function koaServe(ctx: any) {
  await send(ctx, ctx.query.file); // expect-finding: js.path-traversal covers: koa-send
}
async function koaServeRooted(ctx: any) {
  await send(ctx, ctx.params.name, { root: "/srv/public" }); // expect-finding: js.path-traversal
}
// Hardened: a constant path; basename.
async function koaServeSafe(ctx: any) {
  await send(ctx, "index.html", { root: "/srv/public" });
  await send(ctx, path.basename(ctx.query.file), { root: "/srv/public" });
}
// Hardened: an ordinary send(...) whose first argument is not the Koa context.
function mailIt(ctx: any, mailer: any) {
  mailer.send(ctx, ctx.query.to);
}
// Depth parity (phase 3): @fastify/static reply.sendFile.
function fastifyServe(request: any, reply: any) {
  return reply.sendFile(request.query.file); // expect-finding: js.path-traversal covers: Fastify
}
function fastifyServeRooted(request: any, reply: any) {
  return reply.sendFile(request.params.name, "/srv/public"); // expect-finding: js.path-traversal
}
// Hardened: constant / basename.
function fastifyServeSafe(request: any, reply: any) {
  reply.sendFile("index.html");
  return reply.sendFile(path.basename(request.query.file));
}
