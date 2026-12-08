import * as crypto from "crypto";

function hash(data: string) {
  return crypto.createHash("sha1").update(data).digest("hex"); // expect-finding: js.weak-hash-sha1 covers: node:crypto
}

function strongHash(data: string) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

// Depth parity (phase 4): crypto-js.
import CryptoJS from "crypto-js";
function cryptoJsSha1(data: string, key: string) {
  const a = CryptoJS.SHA1(data).toString(); // expect-finding: js.weak-hash-sha1  covers: crypto-js
  const b = CryptoJS.HmacSHA1(data, key).toString(); // expect-finding: js.weak-hash-sha1  covers: crypto-js
  return a + b;
}
// Hardened: SHA-256 / SHA-512 through the same library.
function cryptoJsStrong(data: string, key: string) {
  return CryptoJS.SHA512(data).toString() + CryptoJS.HmacSHA256(data, key).toString();
}
