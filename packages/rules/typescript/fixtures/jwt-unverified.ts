import jwt from "jsonwebtoken";
function check(token: string, key: string) {
  jwt.verify(token, key, { algorithms: ["HS256", "none"] }); // expect-finding: js.jwt-unverified covers: jsonwebtoken
  jwt.verify(token, key, { ignoreExpiration: true }); // expect-finding: js.jwt-unverified
}
function issue(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "none" }); // expect-finding: js.jwt-unverified
}
function claimsOnly(token: string) {
  return jwt.decode(token); // expect-finding: js.jwt-unverified
}
function claimsAfterVerify(token: string, key: string) {
  jwt.verify(token, key, { algorithms: ["HS256"] });
  return jwt.decode(token);
}
// Hardened: pinned algorithm, expiry enforced.
function checkSafe(token: string, key: string) {
  return jwt.verify(token, key, { algorithms: ["HS256"] });
}

// Depth parity (phase 4): jose.
import * as jose from "jose";
import { decodeJwt, jwtVerify } from "jose";
function joseClaimsOnly(token: string) {
  return decodeJwt(token); // expect-finding: js.jwt-unverified  covers: jose
}
function joseNsClaimsOnly(token: string) {
  return jose.decodeJwt(token); // expect-finding: js.jwt-unverified  covers: jose
}
async function joseNone(token: string, key: any) {
  return jwtVerify(token, key, { algorithms: ["HS256", "none"] }); // expect-finding: js.jwt-unverified  covers: jose
}
// Hardened: claims read after jwtVerify in the same function; pinned algorithms.
async function joseVerified(token: string, key: any) {
  await jwtVerify(token, key, { algorithms: ["ES256"] });
  return decodeJwt(token);
}
async function joseNsVerified(token: string, key: any) {
  const { payload } = await jose.jwtVerify(token, key, { algorithms: ["RS256"], issuer: "urn:iss" });
  return [payload, jose.decodeJwt(token)];
}
