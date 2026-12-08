import * as tls from "tls";
function legacy() {
  return tls.createSecureContext({ secureProtocol: "TLSv1_method" }); // expect-finding: js.weak-tls-version covers: node:tls
}
function legacyMin() {
  return tls.connect({ host: "h", port: 443, minVersion: "TLSv1.1" }); // expect-finding: js.weak-tls-version
}
// Hardened: TLS 1.2+.
function modern() {
  return tls.connect({ host: "h", port: 443, minVersion: "TLSv1.2" });
}
