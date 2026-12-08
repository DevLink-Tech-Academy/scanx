function lookup(req: any, doc: any) {
  return xpath.select("//user[name='" + req.query.name + "']", doc); // expect-finding: js.xpath-injection covers: xpath
}
function browser() {
  return document.evaluate("//a[@id='" + location.hash + "']", document, null, 0, null); // expect-finding: js.xpath-injection covers: document.evaluate
}
// Hardened: constant expression.
function fixed(doc: any) {
  return xpath.select("//user", doc);
}

// Depth parity: libxmljs documents evaluate XPath in find() / get().
function libxmlFind(req: any, doc: any) {
  return doc.find("//user[name='" + req.query.name + "']"); // expect-finding: js.xpath-injection covers: libxmljs
}
function libxmlGet(req: any, xmlDoc: any) {
  return xmlDoc.get(`//user[@id='${req.query.id}']`); // expect-finding: js.xpath-injection covers: libxmljs
}
// Hardened: constant expression; a (non-XML) document's get() is not XPath.
function libxmlSafe(req: any, doc: any, xmlDoc: any, record: any) {
  xmlDoc.get("//user", { ns: "urn:x" });
  record.get(req.query.field);
  return doc.find("//user");
}

// Depth parity: fontoxpath evaluates its first argument.
function fontoFind(req: any, dom: any) {
  return evaluateXPathToNodes("//user[name='" + req.query.name + "']", dom); // expect-finding: js.xpath-injection covers: fontoxpath
}
function fontoEval(req: any, dom: any) {
  return fontoxpath.evaluateXPath(`//item[@sku='${req.body.sku}']`, dom); // expect-finding: js.xpath-injection covers: fontoxpath
}
// Hardened: constant expression, request data as an XPath variable.
function fontoSafe(req: any, dom: any) {
  return evaluateXPathToNodes("//user[name=$name]", dom, null, { name: req.query.name });
}
// Hardened: Array.prototype.find with a predicate over request data is not XPath.
function arrayFind(req: any, doc: any[], xmlItems: any[]) {
  const a = doc.find(item => item.id === req.query.id);
  const b = doc.find((item) => item.id === req.query.id);
  const c = xmlItems.find(function (x) { return x.name === req.query.name; });
  const d = doc.find(async ({ id }) => id === req.query.id);
  return [a, b, c, d];
}
