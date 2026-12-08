import io.jsonwebtoken.Jwts;

class JwtUnverified {
  Object parseAny(String token, byte[] key) {
    return Jwts.parser().setSigningKey(key).parse(token); // expect-finding: java.jwt-unverified  covers: jjwt
  }
  Object unsigned(String token) {
    return Jwts.parser().parseClaimsJwt(token); // expect-finding: java.jwt-unverified
  }
  // Hardened: signed-claims parse only.
  Object parseSigned(String token, byte[] key) {
    return Jwts.parser().setSigningKey(key).parseClaimsJws(token);
  }
  Object unrelated(String s) {
    return java.time.LocalDate.parse(s);
  }
  // Phase 4: Auth0 java-jwt decode without verify.
  String auth0Decode(String token) {
    return JWT.decode(token).getSubject(); // expect-finding: java.jwt-unverified  covers: Auth0 java-jwt
  }
  String auth0Verified(String token, Algorithm alg) {
    DecodedJWT jwt = JWT.decode(token);
    JWT.require(alg).build().verify(token);
    return jwt.getSubject();
  }
  // Verified through the decoded JWT (WebGoat JWTHeaderJKUEndpoint shape).
  String auth0VerifiedDecoded(String token, Algorithm alg) {
    var decodedJWT = JWT.decode(token);
    JWT.require(alg).build().verify(decodedJWT);
    return decodedJWT.getSubject();
  }
  String auth0VerifierVar(String token, JWTVerifier verifier) {
    DecodedJWT jwt = JWT.decode(token);
    verifier.verify(token);
    return jwt.getSubject();
  }
  // Safe: decode() read only for the key id / algorithm (JWKS key lookup before verify).
  String auth0KeyId(String t) {
    return JWT.decode(t).getKeyId();
  }
  String auth0Alg(String t) {
    return JWT.decode(t).getAlgorithm();
  }
  // Phase 4: Nimbus JOSE + JWT parse without verify.
  Object nimbusParse(String token) throws Exception {
    return JWTParser.parse(token).getJWTClaimsSet(); // expect-finding: java.jwt-unverified  covers: Nimbus JOSE + JWT
  }
  Object nimbusPlain(String token) throws Exception {
    return PlainJWT.parse(token).getJWTClaimsSet(); // expect-finding: java.jwt-unverified
  }
  Object nimbusSigned(String token) throws Exception {
    return SignedJWT.parse(token).getJWTClaimsSet(); // expect-finding: java.jwt-unverified
  }
  Object nimbusVerified(String token, JWSVerifier verifier) throws Exception {
    SignedJWT jwt = SignedJWT.parse(token);
    if (!jwt.verify(verifier)) throw new SecurityException("bad signature");
    return jwt.getJWTClaimsSet();
  }
  Object nimbusProcessor(String token, ConfigurableJWTProcessor<SecurityContext> processor) throws Exception {
    JWT jwt = JWTParser.parse(token);
    return processor.process(jwt, null);
  }
  // Unrelated decode / parse on other receivers.
  Object otherDecode(String s, Signature sig, byte[] data) throws Exception {
    java.util.Base64.getDecoder().decode(s);
    sig.verify(data);
    return java.net.URLDecoder.decode(s, "UTF-8");
  }
}
