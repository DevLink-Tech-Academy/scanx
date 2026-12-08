import * as crypto from "crypto";

function hash(data: string) {
  return crypto.createHash("md5").update(data).digest("hex"); // expect-finding: js.weak-hash-md5 covers: node:crypto
}

function strongHash(data: string) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

// Depth parity (phase 4): crypto-js and the md5 npm package.
import CryptoJS from "crypto-js";
import md5 from "md5";
import sha256 from "js-sha256";
function cryptoJsMd5(data: string, key: string) {
  const a = CryptoJS.MD5(data).toString(); // expect-finding: js.weak-hash-md5  covers: crypto-js
  const b = CryptoJS.HmacMD5(data, key).toString(); // expect-finding: js.weak-hash-md5  covers: crypto-js
  return a + b;
}
function md5Package(data: string) {
  return md5(data); // expect-finding: js.weak-hash-md5  covers: md5
}
// Hardened: SHA-256 through the same libraries; a same-shaped call of another import.
function cryptoJsStrong(data: string, key: string) {
  return CryptoJS.SHA256(data).toString() + CryptoJS.HmacSHA256(data, key).toString() + sha256(data);
}
