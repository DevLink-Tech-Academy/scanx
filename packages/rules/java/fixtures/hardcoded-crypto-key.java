import javax.crypto.spec.SecretKeySpec;

class HardcodedCryptoKey {
  void literal() {
    new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); // expect-finding: java.hardcoded-crypto-key  covers: JCA SecretKeySpec
  }
  // Hardened: key material from a key store / environment.
  void fromEnv() {
    new SecretKeySpec(System.getenv("APP_KEY").getBytes(), "AES");
  }
  // Phase 4: JWT signing keys.
  Object jjwtKey() {
    return Keys.hmacShaKeyFor("my-super-secret-signing-key-0123456789".getBytes()); // expect-finding: java.hardcoded-crypto-key  covers: jjwt
  }
  Object jjwtBase64Key() {
    return io.jsonwebtoken.security.Keys.hmacShaKeyFor(Decoders.BASE64.decode("c2VjcmV0LXNpZ25pbmcta2V5LTAxMjM0NTY3ODk=")); // expect-finding: java.hardcoded-crypto-key
  }
  String jjwtSignWith(String subject) {
    return Jwts.builder().setSubject(subject).signWith(SignatureAlgorithm.HS256, "my-super-secret").compact(); // expect-finding: java.hardcoded-crypto-key
  }
  Object auth0() {
    return Algorithm.HMAC256("my-super-secret"); // expect-finding: java.hardcoded-crypto-key  covers: Auth0 java-jwt
  }
  Object auth0Qualified() {
    return com.auth0.jwt.algorithms.Algorithm.HMAC512("another-secret-value"); // expect-finding: java.hardcoded-crypto-key
  }
  // Hardened: keys from the environment / a key store; empty or templated placeholders.
  Object jwtFromEnv(byte[] keyBytes, String secret) {
    Keys.hmacShaKeyFor(keyBytes);
    Keys.hmacShaKeyFor(System.getenv("JWT_SECRET").getBytes());
    Algorithm.HMAC256(System.getenv("JWT_SECRET"));
    Algorithm.HMAC256("");
    Algorithm.HMAC256("${jwt.secret}");
    // Documentation placeholders, not real keys.
    Algorithm.HMAC256("changeme");
    Algorithm.HMAC256("<your-secret>");
    Algorithm.HMAC512("xxxxxx");
    Keys.hmacShaKeyFor("YOUR_SECRET_KEY".getBytes());
    Jwts.builder().signWith(SignatureAlgorithm.HS256, secret).compact();
    return Algorithm.HMAC256(secret);
  }
}
