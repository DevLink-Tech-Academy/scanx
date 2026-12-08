function run(req: any, res: any) {
  const q = req.query.q;
  res.send(q); // expect-finding: js.xss-response covers: express
}
function viaWrite(req: any, res: any) {
  res.write("<h1>" + req.query.name + "</h1>"); // expect-finding: js.xss-response
}
// Hardened: HTML-encoded before it reaches the response.
function encoded(req: any, res: any) {
  res.send(escapeHtml(req.query.q));
}
function encodedHe(req: any, res: any) {
  res.send(he.encode(req.query.q));
}
function safe(res: any) {
  res.send("ok");
}
// Depth parity (phase 2): Koa sends a string body starting with "<" as text/html.
async function koaBody(ctx: any) {
  ctx.body = "<p>Hello " + ctx.query.name + "</p>"; // expect-finding: js.xss-response covers: Koa
}
async function koaResponseBody(ctx: any) {
  ctx.response.body = ctx.request.body.bio; // expect-finding: js.xss-response covers: Koa
}
async function koaBodySafe(ctx: any) {
  ctx.body = "<p>Hello " + escapeHtml(ctx.query.name) + "</p>";
}
async function koaBodyConst(ctx: any) {
  ctx.body = "<p>Hello</p>";
}
// An object body is serialised as application/json.
async function koaJson(ctx: any) {
  ctx.body = { name: ctx.query.name };
}
// Object / JSON bodies held in variables or serialised explicitly are JSON, not HTML.
async function koaJsonVars(ctx: any) {
  const user = await db.find({ name: ctx.query.name });
  ctx.body = user;
}
async function koaJsonObjVar(ctx: any) {
  const out = { name: ctx.query.name };
  ctx.body = out;
}
async function koaJsonStringify(ctx: any) {
  ctx.type = "json";
  ctx.body = JSON.stringify({ name: ctx.query.name });
}
// A string-shaped body in an html-named variable is still HTML.
async function koaHtmlVar(ctx: any) {
  const html = "<p>" + ctx.query.name + "</p>";
  ctx.body = html; // expect-finding: js.xss-response
}
// An ordinary object with a body field is not a Koa response.
function notKoa(req: any, message: any) {
  message.body = req.query.text;
}
// Depth parity (phase 2): Fastify with an explicit text/html content type.
async function fastifyHtml(request: any, reply: any) {
  reply.type("text/html").send("<h1>" + request.query.name + "</h1>"); // expect-finding: js.xss-response covers: Fastify
}
async function fastifyHtmlHeader(request: any, reply: any) {
  reply.header("Content-Type", "text/html; charset=utf-8").send(request.body.html); // expect-finding: js.xss-response covers: Fastify
}
async function fastifyJson(request: any, reply: any) {
  reply.type("application/json").send({ name: request.query.name });
}
async function fastifyEscaped(request: any, reply: any) {
  reply.type("text/html").send("<h1>" + escapeHtml(request.query.name) + "</h1>");
}
// An ordinary `send` on a non-reply receiver.
function notReply(request: any, socket: any) {
  socket.type("text/html").send(request.query.name);
}
