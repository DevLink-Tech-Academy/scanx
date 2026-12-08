// scanx-fixture-ignore: *.insecure-cookie (cookies here only carry header-injection data)
function setIt(req: any, res: any) {
  res.setHeader("X-Trace", req.query.trace); // expect-finding: js.header-injection covers: node:http
}
function setViaSet(req: any, res: any) {
  res.set("Content-Disposition", "attachment; filename=" + req.query.f); // expect-finding: js.header-injection covers: express
}
// Hardened: express cookie values are encoded; constant header.
function cookie(req: any, res: any) {
  res.cookie("lang", req.query.lang);
}
function constant(res: any) {
  res.setHeader("X-Frame-Options", "DENY");
}

// Depth parity: Koa's ctx.set writes a response header.
async function koaHeader(ctx: any) {
  ctx.set("X-Trace", ctx.query.trace); // expect-finding: js.header-injection covers: Koa
}
async function koaBodyHeader(ctx: any) {
  ctx.set("Content-Disposition", "attachment; filename=" + ctx.request.body.name); // expect-finding: js.header-injection covers: Koa
}
// Hardened: constant header value.
async function koaSafe(ctx: any) {
  ctx.set("X-Frame-Options", "DENY");
}

// Depth parity: Fastify's reply.header writes a response header.
async function fastifyHeader(request: any, reply: any) {
  reply.header("X-Trace", request.query.trace); // expect-finding: js.header-injection covers: Fastify
}
// Hardened: constant header value.
async function fastifySafe(request: any, reply: any) {
  reply.header("Cache-Control", "no-store");
}
