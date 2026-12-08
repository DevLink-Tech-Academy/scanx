import * as https from "https";
function agent() {
  return new https.Agent({ rejectUnauthorized: false }); // expect-finding: js.cert-validation-disabled covers: node:https
}
function legacyRequest(request: any, u: string) {
  return request({ url: u, strictSSL: false }); // expect-finding: js.cert-validation-disabled covers: request
}
function globalOff() {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // expect-finding: js.cert-validation-disabled covers: NODE_TLS_REJECT_UNAUTHORIZED
}
// Hardened: verification on.
function agentSafe() {
  return new https.Agent({ rejectUnauthorized: true });
}
