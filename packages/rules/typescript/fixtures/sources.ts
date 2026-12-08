// Shared source set (Plan 7 Task 2): one function per framework-idiom source,
// each feeding the SAME sql sink, so a missing source shows as a missing finding.
function fromCookie(req: any, db: any) {
  db.query(req.cookies.session); // expect-finding: js.sql-injection
}
function fromHeader(req: any, db: any) {
  db.query(req.headers.tenant); // expect-finding: js.sql-injection
}
function fromGetter(req: any, db: any) {
  db.query(req.get("x-tenant")); // expect-finding: js.sql-injection
}
function fromWholeQuery(req: any, db: any) {
  const filter = req.query;
  db.query(filter); // expect-finding: js.sql-injection
}
function fromWholeBody(req: any, db: any) {
  const body = req.body;
  db.query(body); // expect-finding: js.sql-injection
}
function fromLocationHash(db: any) {
  db.query(location.hash); // expect-finding: js.sql-injection
}
function fromLocationSearch(db: any) {
  db.query(location.search); // expect-finding: js.sql-injection
}
function fromDocumentUrl(db: any) {
  db.query(document.URL); // expect-finding: js.sql-injection
}
function fromReferrer(db: any) {
  db.query(document.referrer); // expect-finding: js.sql-injection
}
function fromWindowName(db: any) {
  db.query(window.name); // expect-finding: js.sql-injection
}
function fromMessage(event: any, db: any) {
  db.query(event.data); // expect-finding: js.sql-injection
}
// Hardened: a constant never fires, whatever the source set.
function constant(db: any) {
  db.query("SELECT 1");
}
