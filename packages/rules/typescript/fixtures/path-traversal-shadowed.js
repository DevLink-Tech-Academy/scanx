// Depth parity (phase 3 fix pass): a bare readFile / unlink call is the fs one
// only when the file imports it from fs; a same-file function of the same name
// is not a filesystem sink.
const fs = require('fs');
async function unlink(provider) { await db.accounts.remove(provider); }
async function unlinkProvider(req) {
  await unlink(req.body.provider);
}
function readFile(name) { return cache.get(name); }
function readSetting(req) {
  return readFile(req.query.key);
}
// The fs sinks of the same file still report.
function rawRead(req) {
  return fs.readFileSync(req.query.p); // expect-finding: js.path-traversal
}
