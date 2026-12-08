function reflect(req: any, res: any) {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin); // expect-finding: js.cors-reflection covers: express
}
function reflectGet(req: any, res: any) {
  res.header("Access-Control-Allow-Origin", req.get("origin")); // expect-finding: js.cors-reflection
}
// Hardened: fixed origin.
function fixed(res: any) {
  res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
}
// Depth parity (phase 2): Koa reflects the Origin via ctx.set.
async function koaReflect(ctx: any) {
  ctx.set("Access-Control-Allow-Origin", ctx.get("origin")); // expect-finding: js.cors-reflection covers: Koa
}
async function koaReflectHeaders(ctx: any) {
  const origin = ctx.request.headers.origin;
  ctx.set("Access-Control-Allow-Origin", origin); // expect-finding: js.cors-reflection covers: Koa
}
async function koaFixed(ctx: any) {
  ctx.set("Access-Control-Allow-Origin", "https://app.example.com");
}
async function koaVary(ctx: any) {
  ctx.set("Vary", "Origin");
}
