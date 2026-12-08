function handler(err: any, req: any, res: any) {
  res.status(500).send(err.stack); // expect-finding: js.stacktrace-exposure covers: express
}
function jsonErr(err: any, res: any) {
  res.json({ error: err.stack }); // expect-finding: js.stacktrace-exposure
}
// Hardened: generic message; the stack goes to the log.
function handlerSafe(err: any, res: any) {
  console.error(err.stack);
  res.status(500).send("Internal error");
}
// Depth parity (phase 2): Koa error middleware.
async function koaErrors(ctx: any, next: any) {
  try {
    await next();
  } catch (err: any) {
    ctx.status = 500;
    ctx.body = err.stack; // expect-finding: js.stacktrace-exposure covers: Koa
  }
}
async function koaErrorsJson(ctx: any, next: any) {
  try {
    await next();
  } catch (err: any) {
    ctx.body = { error: err.message, trace: err.stack }; // expect-finding: js.stacktrace-exposure covers: Koa
  }
}
async function koaErrorsSafe(ctx: any, next: any) {
  try {
    await next();
  } catch (err: any) {
    console.error(err.stack);
    ctx.body = "Internal error";
  }
}
// An ordinary object with a body field is not a Koa response.
function notKoa(err: any, report: any) {
  report.body = err.stack;
}
