import java.security.MessageDigest;

class WeakHashMd5 {
  void vulnerable() throws Exception {
    MessageDigest md = MessageDigest.getInstance("MD5"); // expect-finding: java.weak-hash-md5  covers: JCA MessageDigest
  }
  void qualified() throws Exception {
    java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5"); // expect-finding: java.weak-hash-md5
    MessageDigest.getInstance("md5", "SUN"); // expect-finding: java.weak-hash-md5
  }
  void safe() throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
  }
  // Phase 4: Commons Codec, Guava and Spring helpers.
  String commonsCodec(String password) {
    return org.apache.commons.codec.digest.DigestUtils.md5Hex(password); // expect-finding: java.weak-hash-md5  covers: Apache Commons Codec
  }
  byte[] commonsCodecRaw(byte[] data) {
    return DigestUtils.md5(data); // expect-finding: java.weak-hash-md5
  }
  Object commonsCodecDigest() {
    return DigestUtils.getMd5Digest(); // expect-finding: java.weak-hash-md5
  }
  Object springVariants(byte[] data, StringBuilder sb) {
    byte[] raw = org.springframework.util.DigestUtils.md5Digest(data); // expect-finding: java.weak-hash-md5
    return DigestUtils.appendMd5DigestAsHex(data, sb); // expect-finding: java.weak-hash-md5
  }
  Object guava(String password) {
    return Hashing.md5().hashString(password, java.nio.charset.StandardCharsets.UTF_8); // expect-finding: java.weak-hash-md5  covers: Guava Hashing
  }
  String spring(byte[] password) {
    return org.springframework.util.DigestUtils.md5DigestAsHex(password); // expect-finding: java.weak-hash-md5  covers: Spring DigestUtils
  }
  // Hardened: SHA-256 helpers; an unrelated md5 helper on another receiver.
  String safeHelpers(String s, byte[] b, ChecksumCache checksums) {
    DigestUtils.sha256Hex(s);
    Hashing.sha256().hashString(s, java.nio.charset.StandardCharsets.UTF_8);
    return checksums.md5Hex(s) + checksums.md5(b) + checksums.md5DigestAsHex(b);
  }
}
