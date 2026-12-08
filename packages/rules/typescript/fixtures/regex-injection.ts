function search(req: any) {
  return new RegExp(req.query.pattern); // expect-finding: js.regex-injection covers: RegExp
}
// Hardened: escaped literal.
function searchSafe(req: any) {
  return new RegExp(_.escapeRegExp(req.query.pattern));
}
