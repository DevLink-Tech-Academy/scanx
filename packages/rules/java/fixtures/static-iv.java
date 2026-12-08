import javax.crypto.spec.IvParameterSpec;

class StaticIv {
  void literal() {
    new IvParameterSpec("1234567890123456".getBytes()); // expect-finding: java.static-iv  covers: JCA IvParameterSpec
  }
  void zero() {
    new IvParameterSpec(new byte[16]); // expect-finding: java.static-iv
  }
  // Hardened: random IV per message.
  void random(byte[] iv) {
    new java.security.SecureRandom().nextBytes(iv);
    new IvParameterSpec(iv);
  }
  // Phase 4: GCM nonce.
  void gcmZero() {
    new GCMParameterSpec(128, new byte[12]); // expect-finding: java.static-iv  covers: JCA GCMParameterSpec
  }
  void gcmLiteral() {
    new javax.crypto.spec.GCMParameterSpec(128, "123456789012".getBytes()); // expect-finding: java.static-iv
  }
  // Hardened: random nonce per message.
  void gcmRandom(byte[] nonce) {
    new java.security.SecureRandom().nextBytes(nonce);
    new GCMParameterSpec(128, nonce);
  }
}
