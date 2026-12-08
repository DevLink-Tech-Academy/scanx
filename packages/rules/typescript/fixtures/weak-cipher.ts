import * as crypto from "crypto";
function des(key: any, iv: any) {
  return crypto.createCipheriv("des-cbc", key, iv); // expect-finding: js.weak-cipher covers: node:crypto
}
function ecb(key: any) {
  return crypto.createCipheriv("aes-128-ecb", key, null); // expect-finding: js.weak-cipher
}
function legacy(key: any) {
  return crypto.createCipher("aes192", key); // expect-finding: js.weak-cipher
}
// Hardened: authenticated mode.
function gcm(key: any, iv: any) {
  return crypto.createCipheriv("aes-256-gcm", key, iv);
}

// Depth parity (phase 4): crypto-js and node-forge.
import CryptoJS from "crypto-js";
import forge from "node-forge";
function cryptoJsWeak(msg: string, key: string, iv: any) {
  const a = CryptoJS.DES.encrypt(msg, key); // expect-finding: js.weak-cipher  covers: crypto-js
  const b = CryptoJS.TripleDES.decrypt(msg, key); // expect-finding: js.weak-cipher  covers: crypto-js
  const c = CryptoJS.RC4.encrypt(msg, key); // expect-finding: js.weak-cipher  covers: crypto-js
  const opts = { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 }; // expect-finding: js.weak-cipher  covers: crypto-js
  return [a, b, c, CryptoJS.AES.encrypt(msg, key, opts)];
}
function forgeWeak(key: any) {
  const a = forge.cipher.createCipher("DES-CBC", key); // expect-finding: js.weak-cipher  covers: node-forge
  const b = forge.cipher.createDecipher('3DES-CBC', key); // expect-finding: js.weak-cipher  covers: node-forge
  const c = forge.cipher.createCipher("AES-ECB", key); // expect-finding: js.weak-cipher  covers: node-forge
  return [a, b, c];
}
// Hardened: AES in CBC / GCM through the same libraries.
function strongLibs(msg: string, key: any, iv: any) {
  const a = CryptoJS.AES.encrypt(msg, key, { iv, mode: CryptoJS.mode.CBC });
  const b = forge.cipher.createCipher("AES-GCM", key);
  const c = forge.cipher.createDecipher("AES-CBC", key);
  return [a, b, c];
}
