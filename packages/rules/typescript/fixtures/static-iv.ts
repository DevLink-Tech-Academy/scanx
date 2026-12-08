import * as crypto from "crypto";
function literalIv(key: any) {
  return crypto.createCipheriv("aes-256-cbc", key, "0000000000000000"); // expect-finding: js.static-iv covers: node:crypto
}
function zeroIv(key: any) {
  return crypto.createCipheriv("aes-256-cbc", key, Buffer.alloc(16)); // expect-finding: js.static-iv
}
// Hardened: random IV.
function randomIv(key: any) {
  return crypto.createCipheriv("aes-256-cbc", key, crypto.randomBytes(16));
}

// Depth parity (phase 4): crypto-js IV parsed from a literal.
import CryptoJS from "crypto-js";
function cryptoJsLiteralIv(msg: string, key: any) {
  const a = CryptoJS.AES.encrypt(msg, key, { iv: CryptoJS.enc.Utf8.parse("1234567890123456") }); // expect-finding: js.static-iv  covers: crypto-js
  const b = CryptoJS.AES.decrypt(msg, key, { mode: CryptoJS.mode.CBC, iv: CryptoJS.enc.Hex.parse('00000000000000000000000000000000') }); // expect-finding: js.static-iv  covers: crypto-js
  return [a, b];
}
// Hardened: random IV, or one parsed from the per-message value sent with the ciphertext.
function cryptoJsRandomIv(msg: string, key: any, ivHex: string) {
  const a = CryptoJS.AES.encrypt(msg, key, { iv: CryptoJS.lib.WordArray.random(16) });
  const b = CryptoJS.AES.decrypt(msg, key, { iv: CryptoJS.enc.Hex.parse(ivHex) });
  return [a, b];
}
