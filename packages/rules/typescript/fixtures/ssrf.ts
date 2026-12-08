function run(req: any) {
  const url = req.query.url;
  fetch(url); // expect-finding: js.ssrf covers: fetch
}

// Depth parity: axios, node:http / node:https and needle.
function viaAxios(req: any) {
  return axios.get(req.query.url); // expect-finding: js.ssrf covers: axios
}
function viaHttp(req: any) {
  return https.get(req.query.url, () => {}); // expect-finding: js.ssrf covers: node:http
}
function viaNeedle(req: any) {
  return needle.get(req.query.url, () => {}); // expect-finding: js.ssrf covers: needle
}
function viaAxiosFixed() {
  return axios.get("https://api.example.com/status");
}

function safe() {
  fetch("https://api.example.com/status");
}

// Depth parity (phase 2): got and superagent.
function viaGot(req: any) {
  return got(req.query.url); // expect-finding: js.ssrf covers: got
}
function viaGotGet(req: any) {
  return got.get(req.query.url, { timeout: { request: 1000 } }); // expect-finding: js.ssrf covers: got
}
function viaGotFixed(req: any) {
  return got.post("https://api.example.com/items", { json: req.body });
}
function viaSuperagent(req: any) {
  return superagent.get(req.query.url); // expect-finding: js.ssrf covers: superagent
}
function viaRequestAlias(req: any) {
  return request.post(req.body.callback).send({ ok: true }); // expect-finding: js.ssrf covers: superagent
}
function viaSuperagentFixed(req: any) {
  return superagent.post("https://api.example.com/items").send(req.body);
}
// An ordinary `get` on a non-client receiver (a Map / Koa's request header getter).
function notClient(req: any, cache: any, ctx: any) {
  cache.get(req.query.key);
  return ctx.request.get(req.query.header);
}
