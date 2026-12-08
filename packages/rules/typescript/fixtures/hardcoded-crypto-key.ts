import * as crypto from "crypto";
function cipher(iv: any) {
  return crypto.createCipheriv("aes-256-gcm", "0123456789abcdef0123456789abcdef", iv); // expect-finding: js.hardcoded-crypto-key covers: node:crypto
}
function mac(msg: string) {
  return crypto.createHmac("sha256", "hmac-secret").update(msg); // expect-finding: js.hardcoded-crypto-key
}
function token(payload: any) {
  return jwt.sign(payload, "jwt-secret-value"); // expect-finding: js.hardcoded-crypto-key covers: jsonwebtoken
}
// Hardened: key material from configuration.
function macSafe(msg: string) {
  return crypto.createHmac("sha256", process.env.HMAC_KEY!).update(msg);
}

// Depth parity (phase 4): crypto-js with a literal passphrase / HMAC key.
import CryptoJS from "crypto-js";
function cryptoJsLiteralKey(msg: string) {
  const a = CryptoJS.AES.encrypt(msg, "my-super-secret-passphrase").toString(); // expect-finding: js.hardcoded-crypto-key  covers: crypto-js
  const b = CryptoJS.AES.decrypt(msg, 'my-super-secret-passphrase'); // expect-finding: js.hardcoded-crypto-key  covers: crypto-js
  const c = CryptoJS.HmacSHA256(msg, "hmac-signing-secret").toString(); // expect-finding: js.hardcoded-crypto-key  covers: crypto-js
  return [a, b, c];
}
// Hardened: key from the environment, a template built from config, an empty placeholder.
function cryptoJsEnvKey(msg: string, tenant: string) {
  const a = CryptoJS.AES.encrypt(msg, process.env.AES_KEY!).toString();
  const b = CryptoJS.HmacSHA256(msg, `${process.env.HMAC_KEY}:${tenant}`).toString();
  const c = CryptoJS.HmacSHA256(msg, "").toString();
  return [a, b, c];
}
// Safe: documentation placeholders, not real keys.
function cryptoJsPlaceholder(msg: string) {
  const a = CryptoJS.AES.encrypt(msg, "YOUR_SECRET_KEY").toString();
  const b = CryptoJS.HmacSHA256(msg, "<your-secret>").toString();
  const c = CryptoJS.AES.encrypt(msg, 'changeme').toString();
  const d = CryptoJS.HmacSHA256(msg, `xxxxxxxx`).toString();
  return [a, b, c, d];
}
