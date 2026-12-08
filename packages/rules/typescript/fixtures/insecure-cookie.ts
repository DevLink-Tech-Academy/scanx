import session from "express-session";
function login(res: any, token: string) {
  res.cookie("sid", token, { httpOnly: true, secure: false }); // expect-finding: js.insecure-cookie covers: express
  res.cookie("pref", token, { httpOnly: false }); // expect-finding: js.insecure-cookie
}
function setup(app: any) {
  app.use(session({ secret: process.env.S, cookie: { secure: false } })); // expect-finding: js.insecure-cookie covers: express-session
}
function setupCookieSession(app: any, cookieSession: any) {
  app.use(cookieSession({ name: "s", keys: [process.env.K], secure: false })); // expect-finding: js.insecure-cookie covers: cookie-session
}
// Hardened: Secure + HttpOnly; unrelated "secure: false" (SMTP STARTTLS) is not a cookie.
function loginSafe(res: any, token: string, nodemailer: any) {
  res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "strict" });
  return nodemailer.createTransport({ host: "smtp", port: 587, secure: false });
}


// Plan 12 Task 6: res.cookie without httpOnly (the default is false); express-session is httpOnly by default.
export function cookieDefaults(res: any, session: any) {
  res.cookie("prefs", "dark"); // expect-finding: js.insecure-cookie
  res.cookie("sid", "v", { secure: true }); // expect-finding: js.insecure-cookie
  res.cookie("sid2", "v", { httpOnly: true, secure: true });
  session({ secret: "x", cookie: { secure: true } });
}

// Final review I5: browser-side jQuery cookies cannot be HttpOnly.
declare const $: any, jQuery: any;
export function prefs(lang: string) {
  $.cookie("lang", lang);
  jQuery.cookie("theme", "dark", { expires: 7 });
}

// Depth parity (phase 4): Koa ctx.cookies.set with a flag switched off.
export function koaLogin(ctx: any, sid: string) {
  ctx.cookies.set("sid", sid, { httpOnly: false }); // expect-finding: js.insecure-cookie  covers: Koa
  ctx.cookies.set("auth", sid, { signed: true, secure: false, sameSite: "lax" }); // expect-finding: js.insecure-cookie  covers: Koa
}
// Hardened: Koa cookie with Secure + HttpOnly (Koa's default is httpOnly: true).
export function koaLoginSafe(ctx: any, sid: string) {
  ctx.cookies.set("sid", sid, { httpOnly: true, secure: true, sameSite: "strict" });
  ctx.cookies.set("sid2", sid, { signed: true, secure: true });
}
