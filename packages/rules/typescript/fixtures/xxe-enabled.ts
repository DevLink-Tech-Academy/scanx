import * as libxml from "libxmljs2";
function parse(data: string) {
  return libxml.parseXml(data, { noblanks: true, noent: true, nocdata: true }); // expect-finding: js.xxe-enabled covers: libxmljs
}
// Hardened: entity expansion off (the default).
function parseSafe(data: string) {
  return libxml.parseXml(data, { noblanks: true });
}
