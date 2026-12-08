function run(req: any, res: any) {
  const target = req.query.url;
  res.redirect(target); // expect-finding: js.open-redirect covers: express
}

function safe(res: any) {
  res.redirect("/login");
}

// Plan 7 Task 6: more redirect sinks (server + DOM).
function viaLocationHeader(req: any, res: any) {
  res.location(req.query.next); // expect-finding: js.open-redirect
}
function domAssign() {
  window.location.href = location.hash.slice(1); // expect-finding: js.open-redirect covers: DOM location
}
function domApi() {
  location.assign(document.referrer); // expect-finding: js.open-redirect
}
// Depth parity (phase 2): Koa ctx.redirect and Fastify reply.redirect.
async function koaRedirect(ctx: any) {
  ctx.redirect(ctx.query.next); // expect-finding: js.open-redirect covers: Koa
}
async function koaRedirectSafe(ctx: any) {
  ctx.redirect("/login");
}
async function fastifyRedirect(request: any, reply: any) {
  return reply.redirect(request.query.next); // expect-finding: js.open-redirect covers: Fastify
}
async function fastifyRedirectCode(request: any, reply: any) {
  return reply.redirect(302, request.query.next); // expect-finding: js.open-redirect covers: Fastify
}
async function fastifyRedirectSafe(reply: any) {
  return reply.redirect("/login");
}
// An ordinary `redirect` on a non-response receiver (koa-router's alias registration).
function routerAlias(ctx: any, router: any) {
  router.redirect("/old", ctx.query.next);
}
