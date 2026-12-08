import javax.crypto.Cipher;

class WeakCipher {
  void des() throws Exception {
    Cipher.getInstance("DES/CBC/PKCS5Padding"); // expect-finding: java.weak-cipher  covers: JCA Cipher
  }
  void ecb() throws Exception {
    Cipher.getInstance("AES/ECB/PKCS5Padding"); // expect-finding: java.weak-cipher
  }
  void aesDefault() throws Exception {
    Cipher.getInstance("AES"); // expect-finding: java.weak-cipher
  }
  void qualified() throws Exception {
    javax.crypto.Cipher.getInstance("RC4"); // expect-finding: java.weak-cipher
  }
  // Hardened: authenticated mode.
  void gcm() throws Exception {
    Cipher.getInstance("AES/GCM/NoPadding");
  }
  // Phase 4: Bouncy Castle lightweight engines.
  Object bcDes() {
    return new PaddedBufferedBlockCipher(new CBCBlockCipher(new DESEngine())); // expect-finding: java.weak-cipher  covers: Bouncy Castle
  }
  Object bcOthers() {
    Object a = new org.bouncycastle.crypto.engines.DESedeEngine(); // expect-finding: java.weak-cipher
    Object b = new RC4Engine(); // expect-finding: java.weak-cipher
    return new BlowfishEngine(); // expect-finding: java.weak-cipher
  }
  Object bcEcb() {
    return new PaddedBufferedBlockCipher(new AESEngine()); // expect-finding: java.weak-cipher
  }
  Object bcEcbNew() {
    return new BufferedBlockCipher(AESEngine.newInstance()); // expect-finding: java.weak-cipher
  }
  // Hardened: AES in an authenticated / chained mode.
  Object bcGcm() {
    Object g = new GCMBlockCipher(new AESEngine());
    Object c = new PaddedBufferedBlockCipher(new CBCBlockCipher(new AESEngine()));
    return GCMBlockCipher.newInstance(AESEngine.newInstance());
  }
}
