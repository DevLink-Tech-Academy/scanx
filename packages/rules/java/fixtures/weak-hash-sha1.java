import java.security.MessageDigest;

class WeakHashSha1 {
  void vulnerable() throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-1"); // expect-finding: java.weak-hash-sha1  covers: JCA MessageDigest
  }
  void vulnerableAlias() throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA1"); // expect-finding: java.weak-hash-sha1
  }
  void provider() throws Exception {
    java.security.MessageDigest.getInstance("SHA1", "SUN"); // expect-finding: java.weak-hash-sha1
    MessageDigest.getInstance("SHA"); // expect-finding: java.weak-hash-sha1
  }
  void safe() throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
  }
  // Phase 4: Commons Codec and Guava helpers.
  String commonsCodec(String password) {
    return DigestUtils.sha1Hex(password); // expect-finding: java.weak-hash-sha1  covers: Apache Commons Codec
  }
  Object commonsCodecDigest() {
    byte[] raw = org.apache.commons.codec.digest.DigestUtils.sha1("x"); // expect-finding: java.weak-hash-sha1
    return DigestUtils.getSha1Digest(); // expect-finding: java.weak-hash-sha1
  }
  Object commonsCodecLegacy(String s) {
    byte[] raw = DigestUtils.sha(s); // expect-finding: java.weak-hash-sha1
    String hex = DigestUtils.shaHex(s); // expect-finding: java.weak-hash-sha1
    return DigestUtils.getShaDigest(); // expect-finding: java.weak-hash-sha1
  }
  Object guava(String password) {
    return Hashing.sha1().hashString(password, java.nio.charset.StandardCharsets.UTF_8); // expect-finding: java.weak-hash-sha1  covers: Guava Hashing
  }
  // Hardened: SHA-256 helpers; an unrelated sha1 helper on another receiver.
  String safeHelpers(String s, ChecksumCache checksums) {
    DigestUtils.sha256Hex(s);
    DigestUtils.getSha256Digest();
    Hashing.sha512();
    return checksums.sha1Hex(s) + checksums.sha1();
  }
}
