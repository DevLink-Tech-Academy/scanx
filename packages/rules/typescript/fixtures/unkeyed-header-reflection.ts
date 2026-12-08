function link(req: any, res: any) {
  const host = req.headers["x-forwarded-host"];
  res.send(`<a href="https://${host}/reset">reset</a>`); // expect-finding: js.unkeyed-header-reflection covers: express
}
// Hardened: a configured origin.
function linkSafe(req: any, res: any, config: any) {
  res.send(`<a href="https://${config.host}/reset">reset</a>`);
}
